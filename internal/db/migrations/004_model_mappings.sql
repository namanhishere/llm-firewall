-- +goose Up
CREATE TABLE model_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    model_name TEXT NOT NULL,
    provider_id INTEGER NOT NULL REFERENCES providers(id),
    provider_model_name TEXT NOT NULL
);

-- +goose Down
DROP TABLE IF EXISTS model_mappings;
