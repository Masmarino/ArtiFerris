-- What an API token may do. `scopes` is null for the tokens made before this column: they keep opening npm and Docker
-- with their owner's rights, and nothing else. `repository_ids` is null for a token that is not limited; it is a list
-- and not a join table so that deleting a repository can never leave a limited token looking unlimited.
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS scopes TEXT[];
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS repository_ids UUID[];
