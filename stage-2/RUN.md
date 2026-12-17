# RUN.md

Stage 2 (ecosystems, dashboard, yanks, freezes, import, plans). The stage-1
requirements continue to apply; this stage adds per-ecosystem versions,
`POST /yanks`, `POST /freezes`, `GET /dashboard`, the `?ecosystem=` filter on
`GET /exposures`, grouped slot accounting in plans, and `/_test/import` of a
stage-1 export.

Build the service and start it. No manual setup required.

```sh
# From this directory (stage-1/):
docker build -t exposure .
docker run -d --name exposure -e PORT=8080 -p 8080:8080 exposure
```

The service listens on `0.0.0.0:PORT` (default `8080`) and is healthy when
`GET /health` returns `200`.

State is kept in `/data` inside the container. To keep state across a
container restart, mount a volume:

```sh
docker run -d --name exposure -e PORT=8080 -p 8080:8080 \
  -v exposure-data:/data exposure
```

To stop and remove:

```sh
docker rm -f exposure
```

## Running without Docker

```sh
cd stage-1
python3 src/server.py            # reads PORT (default 8080) and EXPOSURE_DATA
```

The data directory defaults to `stage-1/data/`; override with
`EXPOSURE_DATA=/some/dir`.
