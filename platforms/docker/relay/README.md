# Run a private relay for Connect invites

Use this optional container if you want to choose which computers can use
your relay. Each computer still runs Connect. The relay forwards encrypted
traffic when a direct route is unavailable. It can see device identifiers,
network addresses, connection times and traffic volume. Clients can switch
to a direct connection when one is available.

You need Docker Compose, a DNS name and a certificate for that name from
a publicly trusted issuer. The example uses TCP port 8443. You can map
it to 443 on a dedicated host. Allow inbound traffic only where needed.

## Start with two devices

1. On each computer open **Settings** and copy **Connect device ID**.
   Use the full 64-character value. Keep invitations and private keys out
   of this list. Adding an ID permits use of the relay. The two computers
   still need to pair before they can share anything.
2. Outside your source checkout, put the full PEM certificate chain in
   `chain.pem` and the private key in `key.pem` in a dedicated directory.
   Give the non-root container user (UID 65532) read access. Keep the
   private key inaccessible to other users. Mount only this directory.
3. From `platforms/docker/relay`, replace the sample values and start the relay.

```sh
export RELAY_DEVICE_IDS="FIRST_DEVICE_ID SECOND_DEVICE_ID"
export RELAY_TLS_DIR=/srv/connect-relay/tls
export RELAY_LISTEN_IP=127.0.0.1
export RELAY_PORT=8443
docker compose config --quiet
docker compose up --build -d
docker compose ps
```

The initial bind is local. Check the certificate and name with a local request.
Substitute your real DNS name in both places.

```sh
curl --fail --resolve relay.example.org:8443:127.0.0.1 https://relay.example.org:8443/ping
```

Set `RELAY_LISTEN_IP` to the host's reachable interface address and run
`docker compose up -d` again. Check the same HTTPS address from each device,
omitting `--resolve`. If your network blocks inbound connections, use a host
that both devices can reach. A machine behind carrier-grade NAT may need
a different location for this container.

4. On both computers, choose **Settings > Network > My own relay** and enter
   `https://relay.example.org:8443`. Save, restart Connect and make a new
   invite. The command-line equivalent is
   `autoyou-connect host --network https://relay.example.org:8443`.

To change the list, edit `RELAY_DEVICE_IDS` and run
`docker compose up -d --force-recreate`. Recreate after certificate renewal,
too. Use `docker compose down` to stop the relay. **Removing a device from
the relay does not revoke its pairing.** In Connect, open **Devices**,
choose **Permissions** and **Remove device** to revoke it.

## Scope and maintenance

- The image builds the upstream [Iroh relay](https://docs.rs/crate/iroh-relay/1.3.0)
  with a locked dependency graph. It starts with an explicit allowlist, a
  read-only filesystem and TLS. The plain HTTP listener stays on loopback
  inside the container. Metrics and QUIC address discovery are off.
- An empty device list or unreadable key prevents startup. Inspect
  `docker compose logs --tail=50 relay` locally. Review before sharing logs.
- Set a bandwidth budget with your hosting provider. Review upstream
  releases, base image digests and dependency notices when rebuilding.
  This example is for building on your own host.
- This service handles the invite connection. It does not provide user
  accounts, model hosting, a desktop service, or call relay credentials.
  To host a shared space, see the [headless host](../README.md).
