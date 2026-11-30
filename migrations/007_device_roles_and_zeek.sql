ALTER TABLE network_observations
    DROP CONSTRAINT network_observations_source_check,
    ADD CONSTRAINT network_observations_source_check
        CHECK (source IN ('nmap', 'wireshark', 'wireshark-ipv4', 'wireshark-ipv6', 'zeek-conn', 'osquery'));

CREATE TABLE network_device_roles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    address inet NOT NULL CHECK (masklen(address) = CASE family(address) WHEN 4 THEN 32 ELSE 128 END),
    role text NOT NULL CHECK (role IN ('workstation', 'server', 'switch', 'firewall', 'unknown')),
    submitter uuid NOT NULL REFERENCES users,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, address)
);