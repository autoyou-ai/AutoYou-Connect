# Hosting a space in Docker

To run a private relay for invite links, follow the [relay setup](relay/README.md).
Use the steps below to run a Connect host that people join.

A hosted space is the CLI's `host` running in a container: people join it
from the desktop app with its `autoyou-connect://connect` link, see who is online,
chat together, and open the apps it shares.

```sh
docker build -f platforms/docker/Dockerfile -t autoyou-connect .
docker run --rm -it --network none -v team-space:/data \
  autoyou-connect security password --password
docker run -d --name team-space --restart unless-stopped -v team-space:/data \
  autoyou-connect host --name "Team space" --space \
  --dashboard off --no-browser
docker logs team-space          # the autoyou-connect://connect link and QR code
```

Build from a clean standalone source checkout. The build context excludes local
profiles, credentials, Git history and generated output. The runtime uses an
unprivileged user and includes the application license, dependency inventory
and complete Cargo redistribution notices. Docker stop sends SIGINT so the
headless host can shut down cleanly.

* The default network ("anywhere") needs no published ports: connections use
  relays and hole punching, end-to-end encrypted. For direct-only hosting,
  publish UDP and advertise the address:
  `-p 7400:7400/udp ... host --network direct --port 7400 --advertise 203.0.113.10:7400`.
* To share another container, attach both to a user-defined Docker network and
  add `--share board=http://board:3000` to the host command. The application
  container must be named `board` and listen on port 3000 on that network.
* The example initializes password protection before starting the host. The
  default container command preserves the volume's security policy. A new
  profile without initialization uses single-use invites.
* Stop the host before changing its password or members with a second CLI
  process. Use a one-shot container with the same volume for `security`,
  `peers`, `revoke` or `scopes`, then start the host again. A second process
  does not update a running host's in-memory authority.
* Run several containers to host several spaces; one desktop app can join them
  all at once.

## Verify the image

The test harness has its own image target; Python is not installed in the
runtime. From the source root:

```sh
docker build --target smoke -f platforms/docker/Dockerfile -t autoyou-connect-smoke .
python3 scripts/verify_container.py --image autoyou-connect --smoke-image autoyou-connect-smoke
```

The verifier checks the executable architecture/version and redistribution
notices, a detached host with closed stdin and graceful shutdown, then two MCP
processes using the exact runtime binary. The processes pair, forward HTTP and
WebSockets, exchange chat, disconnect and close cleanly. Test containers have no
external network, a read-only root filesystem and temporary in-memory state.
Only the verifier's own containers are removed. Native x64 and ARM64 container
checks run in source CI. These tests cover the headless engine, not physical
desktop capture, sound or native input.
