# RUN.md

Stage 4 (revisions, late scans and accepted risk). The stage-1 to stage-3
requirements continue to apply; this stage adds:

- `POST /advisories/{id}/amendments` and `POST /advisories/{id}/withdrawal`
  (feed). An amendment carries `day` and at least one of `ranges` and
  `severity`; from then on the advisory has the new values. A withdrawal
  carries `day` only; from then on the advisory exposes nothing. The advisory
  record always carries `amended_day` and `withdrawn_day`.
- `POST /advisories/{id}/exploited` may carry `since` (the day from which the
  advisory has been exploited); `exploited_day` becomes `since`, or the flag's
  `day` without it.
- Moment-based exposures: a deployment runs, at a moment, what its last scan up
  to that moment reported; an advisory has, at a moment, the ranges and
  severity of its last amendment up to that moment (or its published values).
  `fix_by` is `opened_day` plus the days for the advisory's severity on the day
  read.
- Late scans: a scan's `day` may be up to 14 lower than the highest accepted
  `day` (any lower is `409 stale_time`); every other request keeps the stage-1
  rule. `last_scan_day` is the highest `day` among the deployment's scans.
- `GET /exposures` and `GET /summary` accept `known` together with `as_of`: a
  day from `as_of` up to the highest accepted `day`. With `known`, the response
  shows day `as_of` as the service knew it at the end of day `known`.
- `POST /acceptances` (team for own deployments, or ops): a team accepts the
  risk of an exposure until a day. Every exposure record carries
  `accepted_until`; on a day it is accepted an exposure is not `overdue` and
  weighs 0, and a plan does not count it.

Build the service and start it. No manual setup required.

```sh
# From this directory (stage-4/):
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
cd stage-4
python3 src/server.py            # reads PORT (default 8080) and EXPOSURE_DATA
```

The data directory defaults to `stage-4/data/`; override with
`EXPOSURE_DATA=/some/dir`.

## Importing a stage-3 export

`POST /_test/import` accepts a document exported by the stage-3 service (as
well as this stage's own v4 exports). Its advisories were never amended or
withdrawn, it has no acceptances, and the quarter continues from where the
export left it. After such an import, a scan dated before the document's
highest `day` is `409 stale_time`, and `known` must also be at least that day.
