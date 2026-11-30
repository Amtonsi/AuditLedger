ALTER TABLE network_observations
    DROP CONSTRAINT network_observations_source_check,
    ADD CONSTRAINT network_observations_source_check
        CHECK (source IN ('nmap', 'wireshark', 'wireshark-ipv4', 'wireshark-ipv6'));