"""Tests for source_fetcher — mock git, cache reuse, batch failures."""

from __future__ import annotations

import asyncio
import io
import time
from unittest.mock import AsyncMock, MagicMock, patch
from zipfile import ZipFile

import pytest

from agent_rep.scanners.source_fetcher import (
    FetchedSkill,
    _cache_path,
    _clawhub_download_url,
    _fetch_key,
    _is_cache_fresh,
    _is_clawhub_skill_url,
    _normalize_clone_url,
    _url_hash,
    cleanup_cache,
    fetch_batch,
    fetch_skill_source,
)


class TestUrlHash:
    def test_deterministic(self):
        h1 = _url_hash("https://github.com/org/repo")
        h2 = _url_hash("https://github.com/org/repo")
        assert h1 == h2
        assert len(h1) == 16

    def test_different_urls(self):
        h1 = _url_hash("https://github.com/org/repo1")
        h2 = _url_hash("https://github.com/org/repo2")
        assert h1 != h2


class TestNormalizeCloneUrl:
    def test_git_protocol_converted(self):
        assert _normalize_clone_url("git://github.com/org/repo") == "https://github.com/org/repo"

    def test_https_unchanged(self):
        assert _normalize_clone_url("https://github.com/org/repo") == "https://github.com/org/repo"

    def test_non_github_git_protocol_unchanged(self):
        assert _normalize_clone_url("git://gitlab.com/org/repo") == "git://gitlab.com/org/repo"


class TestClawHubHelpers:
    def test_identifies_clawhub_skill_urls(self):
        assert _is_clawhub_skill_url("https://clawhub.ai/skills/openclaw-skill-vetter")
        assert not _is_clawhub_skill_url("https://github.com/openclaw/clawhub")

    def test_builds_clawhub_download_url(self):
        assert (
            _clawhub_download_url(
                "https://clawhub.ai/skills/openclaw-skill-vetter",
                "clawhub:openclaw-skill-vetter@1.0.0",
            )
            == "https://clawhub.ai/api/v1/download?slug=openclaw-skill-vetter&version=1.0.0"
        )

    def test_fetch_key_uses_versioned_download_url_for_clawhub(self):
        assert _fetch_key(
            "https://clawhub.ai/skills/openclaw-skill-vetter",
            "clawhub:openclaw-skill-vetter@1.0.0",
        ) == "https://clawhub.ai/api/v1/download?slug=openclaw-skill-vetter&version=1.0.0"


class TestCacheFreshness:
    def test_fresh_cache(self, tmp_path):
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        head = git_dir / "HEAD"
        head.write_text("ref: refs/heads/main")
        assert _is_cache_fresh(tmp_path)

    def test_stale_cache(self, tmp_path):
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        head = git_dir / "HEAD"
        head.write_text("ref: refs/heads/main")
        # Make the file old
        import os

        old_time = time.time() - (8 * 24 * 3600)  # 8 days ago
        os.utime(head, (old_time, old_time))
        assert not _is_cache_fresh(tmp_path)

    def test_no_git_dir(self, tmp_path):
        assert not _is_cache_fresh(tmp_path)


class TestFetchSkillSource:
    @pytest.mark.asyncio
    async def test_cache_hit(self, tmp_path):
        """Should return cached path without cloning if cache is fresh."""
        url = "https://github.com/test/repo"
        dest = _cache_path(tmp_path, url)
        git_dir = dest / ".git"
        git_dir.mkdir(parents=True)
        (git_dir / "HEAD").write_text("ref: refs/heads/main")

        result = await fetch_skill_source(url, cache_dir=tmp_path)
        assert result == dest

    @pytest.mark.asyncio
    async def test_clone_success(self, tmp_path):
        """Should clone when no cache exists."""
        url = "https://github.com/test/repo"

        mock_proc = AsyncMock()
        mock_proc.returncode = 0
        mock_proc.communicate = AsyncMock(return_value=(b"", b""))

        with patch("agent_rep.scanners.source_fetcher.asyncio.create_subprocess_exec",
                    return_value=mock_proc) as mock_exec:
            result = await fetch_skill_source(url, cache_dir=tmp_path)

        assert result == _cache_path(tmp_path, url)
        mock_exec.assert_called_once()
        call_args = mock_exec.call_args[0]
        assert call_args[:2] == ("git", "clone")
        assert "--depth" in call_args
        assert "1" in call_args

    @pytest.mark.asyncio
    async def test_clone_failure(self, tmp_path):
        """Should raise RuntimeError on clone failure."""
        url = "https://github.com/test/bad-repo"

        mock_proc = AsyncMock()
        mock_proc.returncode = 128
        mock_proc.communicate = AsyncMock(return_value=(b"", b"fatal: not found"))

        with patch("agent_rep.scanners.source_fetcher.asyncio.create_subprocess_exec",
                    return_value=mock_proc), \
             pytest.raises(RuntimeError, match="git clone failed"):
            await fetch_skill_source(url, cache_dir=tmp_path)

    @pytest.mark.asyncio
    async def test_force_reclone(self, tmp_path):
        """Should reclone when force=True even if cache is fresh."""
        url = "https://github.com/test/repo"
        dest = _cache_path(tmp_path, url)
        git_dir = dest / ".git"
        git_dir.mkdir(parents=True)
        (git_dir / "HEAD").write_text("ref: refs/heads/main")

        mock_proc = AsyncMock()
        mock_proc.returncode = 0
        mock_proc.communicate = AsyncMock(return_value=(b"", b""))

        with patch("agent_rep.scanners.source_fetcher.asyncio.create_subprocess_exec",
                    return_value=mock_proc) as mock_exec:
            await fetch_skill_source(url, cache_dir=tmp_path, force=True)

        mock_exec.assert_called_once()

    @pytest.mark.asyncio
    async def test_downloads_and_extracts_clawhub_archive(self, tmp_path):
        archive_bytes = io.BytesIO()
        with ZipFile(archive_bytes, "w") as zf:
            zf.writestr("package/SKILL.md", "---\nname: test\n---\n# Test")
            zf.writestr("package/README.md", "# Readme")

        mock_response = MagicMock()
        mock_response.content = archive_bytes.getvalue()
        mock_response.raise_for_status.return_value = None

        mock_client = AsyncMock()
        mock_client.get.return_value = mock_response
        mock_client_cm = AsyncMock()
        mock_client_cm.__aenter__.return_value = mock_client
        mock_client_cm.__aexit__.return_value = False

        with patch(
            "agent_rep.scanners.source_fetcher.httpx.AsyncClient",
            return_value=mock_client_cm,
        ):
            result = await fetch_skill_source(
                "https://clawhub.ai/skills/openclaw-skill-vetter",
                cache_dir=tmp_path,
                skill_id="clawhub:openclaw-skill-vetter@1.0.0",
            )

        assert result == _cache_path(
            tmp_path,
            "https://clawhub.ai/api/v1/download?slug=openclaw-skill-vetter&version=1.0.0",
        )
        assert (result / "SKILL.md").exists()
        assert (result / "README.md").exists()


class TestFetchBatch:
    @pytest.mark.asyncio
    async def test_batch_success(self, tmp_path):
        skills = [("skill1", "https://github.com/test/repo1"),
                  ("skill2", "https://github.com/test/repo2")]

        async def _mock_fetch(url, *, cache_dir, skill_id=None, force=False):
            dest = _cache_path(cache_dir, url)
            dest.mkdir(parents=True, exist_ok=True)
            return dest

        with patch("agent_rep.scanners.source_fetcher.fetch_skill_source",
                    side_effect=_mock_fetch):
            results = await fetch_batch(skills, cache_dir=tmp_path)

        assert len(results) == 2
        assert all(isinstance(r, FetchedSkill) for r in results)
        assert results[0].skill_id == "skill1"
        assert results[1].skill_id == "skill2"

    @pytest.mark.asyncio
    async def test_batch_partial_failure(self, tmp_path):
        skills = [("skill1", "https://github.com/test/repo1"),
                  ("skill2", "https://github.com/test/bad-repo")]

        call_count = 0

        async def _mock_fetch(url, *, cache_dir, skill_id=None, force=False):
            nonlocal call_count
            call_count += 1
            if "bad-repo" in url:
                raise RuntimeError("clone failed")
            dest = _cache_path(cache_dir, url)
            dest.mkdir(parents=True, exist_ok=True)
            return dest

        with patch("agent_rep.scanners.source_fetcher.fetch_skill_source",
                    side_effect=_mock_fetch):
            results = await fetch_batch(skills, cache_dir=tmp_path)

        assert len(results) == 1
        assert results[0].skill_id == "skill1"


    @pytest.mark.asyncio
    async def test_batch_deduplicates_urls(self, tmp_path):
        """Multiple skills sharing the same URL should only clone once."""
        shared_url = "https://github.com/test/monorepo"
        skills = [
            ("skill1", shared_url),
            ("skill2", shared_url),
            ("skill3", shared_url),
        ]

        fetch_count = 0

        async def _mock_fetch(url, *, cache_dir, skill_id=None, force=False):
            nonlocal fetch_count
            fetch_count += 1
            dest = _cache_path(cache_dir, url)
            dest.mkdir(parents=True, exist_ok=True)
            return dest

        with patch("agent_rep.scanners.source_fetcher.fetch_skill_source",
                    side_effect=_mock_fetch):
            results = await fetch_batch(skills, cache_dir=tmp_path)

        assert fetch_count == 1  # Only one clone for the shared URL
        assert len(results) == 3  # All three skills get results
        assert {r.skill_id for r in results} == {"skill1", "skill2", "skill3"}
        # All point to the same local path
        assert len({r.local_path for r in results}) == 1

    @pytest.mark.asyncio
    async def test_batch_deduplicates_clawhub_versions_by_download_key(self, tmp_path):
        skills = [
            ("clawhub:skill-a@1.0.0", "https://clawhub.ai/skills/skill-a"),
            ("clawhub:skill-a@1.0.0", "https://clawhub.ai/skills/skill-a"),
            ("clawhub:skill-a@2.0.0", "https://clawhub.ai/skills/skill-a"),
        ]

        fetch_calls = []

        async def _mock_fetch(url, *, cache_dir, skill_id=None, force=False):
            fetch_calls.append((url, skill_id))
            dest = _cache_path(cache_dir, _fetch_key(url, skill_id))
            dest.mkdir(parents=True, exist_ok=True)
            return dest

        with patch("agent_rep.scanners.source_fetcher.fetch_skill_source", side_effect=_mock_fetch):
            results = await fetch_batch(skills, cache_dir=tmp_path)

        assert len(fetch_calls) == 2
        assert {call[1] for call in fetch_calls} == {
            "clawhub:skill-a@1.0.0",
            "clawhub:skill-a@2.0.0",
        }
        assert len(results) == 3

    @pytest.mark.asyncio
    async def test_batch_limits_parallel_clawhub_downloads(self, tmp_path):
        skills = [
            (f"clawhub:skill-{idx}@1.0.0", f"https://clawhub.ai/skills/skill-{idx}")
            for idx in range(4)
        ]

        active = 0
        peak = 0

        async def _mock_fetch(url, *, cache_dir, skill_id=None, force=False):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            dest = _cache_path(cache_dir, _fetch_key(url, skill_id))
            dest.mkdir(parents=True, exist_ok=True)
            active -= 1
            return dest

        with patch("agent_rep.scanners.source_fetcher.fetch_skill_source", side_effect=_mock_fetch):
            results = await fetch_batch(skills, cache_dir=tmp_path, max_parallel=5)

        assert len(results) == 4
        assert peak == 2


class TestCleanupCache:
    def test_cleanup_removes_stale(self, tmp_path):
        import os

        # Create stale entry
        stale = tmp_path / "stale_entry"
        git_dir = stale / ".git"
        git_dir.mkdir(parents=True)
        head = git_dir / "HEAD"
        head.write_text("ref: refs/heads/main")
        old_time = time.time() - (31 * 24 * 3600)
        os.utime(head, (old_time, old_time))

        # Create fresh entry
        fresh = tmp_path / "fresh_entry"
        git_dir2 = fresh / ".git"
        git_dir2.mkdir(parents=True)
        (git_dir2 / "HEAD").write_text("ref: refs/heads/main")

        removed = cleanup_cache(tmp_path, max_age_days=30)
        assert removed == 1
        assert not stale.exists()
        assert fresh.exists()

    def test_cleanup_nonexistent_dir(self, tmp_path):
        removed = cleanup_cache(tmp_path / "nonexistent")
        assert removed == 0
