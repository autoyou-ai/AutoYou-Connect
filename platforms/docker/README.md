# Hosting a space in Docker

A hosted space is the CLI's `host` running in a container: people join it
from the desktop app with its `autoyou-connect://connect` link, see who is online,
chat together, and open the apps it shares.

```sh
docker build -f platforms/docker/Dockerfile -t autoyou-connect .
docker run -d --name team-space --restart unless-stopped -v team-space:/data \
  autoyou-connect host --name "Team space" --space --security link \
  --share board=http://board:3000 --dashboard off --no-browser
docker logs team-space          # the autoyou-connect://connect link and QR code
```

* The default network ("anywhere") needs no published ports: connections use
  relays and hole punching, end-to-end encrypted. For direct-only hosting,
  publish UDP and advertise the address:
  `-p 7400:7400/udp ... host --network direct --port 7400 --advertise 203.0.113.10:7400`.
* Share other containers by name on a shared Docker network.
* Add `--security password` (and set the password with
  `docker exec -it team-space autoyou-connect security password --password`)
  for spaces whose link travels widely. Manage members with
  `docker exec team-space autoyou-connect peers|revoke|scopes`.
* Run several containers to host several spaces; one desktop app can join them
  all at once.

Status: the image has not been built in this pass.
