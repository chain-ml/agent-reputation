-- Add MCP server references column to skills table
ALTER TABLE skills ADD COLUMN IF NOT EXISTS mcp_server_refs JSONB DEFAULT '[]'::jsonb;
