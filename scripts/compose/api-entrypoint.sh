#!/bin/sh
set -eu

# Сервер на Rust намеренно разрешает привязку только к loopback-адресам. Его API и
# исполнитель работают на разных частных loopback-портах, а наружу публикуется порт Compose.
socat TCP-LISTEN:8080,fork,reuseaddr TCP:127.0.0.1:8082 &
socat TCP-LISTEN:8081,fork,reuseaddr TCP:127.0.0.1:8082 &
exec auditledger-server serve 127.0.0.1:8082
