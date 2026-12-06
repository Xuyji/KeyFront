-- Relational model: accounts, catalog rights and keys. Strong consistency matters here
-- (a cancelled subscription must stop licenses), and the queries are point lookups by key.
-- Times are epoch seconds.

CREATE TABLE users (
  user_id     VARCHAR(64) PRIMARY KEY,
  country     CHAR(2)     NOT NULL,
  max_streams INT         NOT NULL CHECK (max_streams > 0)
);

CREATE TABLE products (
  product_id VARCHAR(32)  PRIMARY KEY,
  name       VARCHAR(128) NOT NULL
);

CREATE TABLE subscriptions (
  user_id    VARCHAR(64) NOT NULL REFERENCES users(user_id),
  product_id VARCHAR(32) NOT NULL REFERENCES products(product_id),
  expires_at BIGINT      NOT NULL,
  PRIMARY KEY (user_id, product_id)
);

CREATE TABLE titles (
  title_id     VARCHAR(64) PRIMARY KEY,
  product_id   VARCHAR(32) NOT NULL REFERENCES products(product_id),
  rental_hours INT          -- rental window when the title can be rented; NULL otherwise
);

CREATE TABLE title_territories (
  title_id VARCHAR(64) NOT NULL REFERENCES titles(title_id),
  country  CHAR(2)     NOT NULL,
  PRIMARY KEY (title_id, country)
);

CREATE TABLE purchases (
  user_id      VARCHAR(64) NOT NULL REFERENCES users(user_id),
  title_id     VARCHAR(64) NOT NULL REFERENCES titles(title_id),
  kind         VARCHAR(4)  NOT NULL CHECK (kind IN ('BUY', 'RENT')),
  purchased_at BIGINT      NOT NULL,
  PRIMARY KEY (user_id, title_id)
);

-- One key per track type, as packagers do for multi-key DRM (UHD keys never leave L1 devices).
CREATE TABLE content_keys (
  kid         VARCHAR(32)    PRIMARY KEY,
  title_id    VARCHAR(64)    NOT NULL REFERENCES titles(title_id),
  track       VARCHAR(8)     NOT NULL CHECK (track IN ('UHD', 'HD', 'SD', 'AUDIO')),
  kek_version INT            NOT NULL,
  wrapped     VARBINARY(128) NOT NULL
);
CREATE INDEX content_keys_by_title ON content_keys(title_id);

CREATE TABLE devices (
  device_id      VARCHAR(64)  PRIMARY KEY,
  user_id        VARCHAR(64)  REFERENCES users(user_id),
  model          VARCHAR(64)  NOT NULL,
  security_level INT          NOT NULL CHECK (security_level BETWEEN 1 AND 3),
  sign_key       VARCHAR(256) NOT NULL,
  enc_key        VARCHAR(256) NOT NULL,
  not_after      BIGINT       NOT NULL,
  registered_at  BIGINT       NOT NULL,
  revoked_at     BIGINT
);
CREATE INDEX devices_by_user ON devices(user_id);
