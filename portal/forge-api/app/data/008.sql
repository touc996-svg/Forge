ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'issued' CHECK(kind IN ('issued','browser'));
