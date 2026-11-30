CREATE TABLE administrator_mfa_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    required boolean
);

INSERT INTO administrator_mfa_policy DEFAULT VALUES;
