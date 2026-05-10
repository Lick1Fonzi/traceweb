# traceweb

A web server in C that traceroutes back to every visitor and scans their adjacent subnet, serving the results as an HTML page.

The point is to demonstrate that any web server with raw socket access can silently map the network path to a client — exposing ISP infrastructure, geographic routing, and neighboring hosts on the same IP block — using only information volunteered by the TCP connection.

## How it works

When a browser hits `GET /`, the server:

1. Reads the client IP from `accept()`, or from `X-Forwarded-For` if behind a reverse proxy
2. Fires ICMP echo probes with TTL=1, 2, ..., N toward that IP
3. Collects ICMP Time Exceeded replies to reconstruct each hop
4. Scans the /29 subnet around the client IP for live hosts via ICMP echo
5. Returns an HTML page with the full route map and discovered neighbors

Traceroute and host discovery run in parallel threads per connection. The browser user receives a normal HTTP response with no indication the server performed any of this.

## What it reveals

- The client's ISP (reverse DNS on the first public hop)
- Full routing path with per-hop RTT
- Which datacenter or IXP the traffic transits
- Live hosts on the client's /29 subnet (most useful when the client has a public IP)

## Requirements

- Linux
- `CAP_NET_RAW` on the binary (or run as root)
- GCC, pthreads

## Build

```
make
sudo setcap cap_net_raw+ep ./traceweb
```

`setcap` must be re-applied after every recompile since the linker replaces the binary inode and capabilities are tied to the inode.

## Run

### On a VPS (simplest case)

Deploy the binary, set the capability, run it:

```
./traceweb 80
```

Anyone who curls or browses to your server's IP gets tracerouted. The client IP comes directly from `accept()` — no tunnel or extra configuration needed.

```
curl http://<your-vps-ip>/
```

### Local machine via SSH tunnel

If running on a machine without a public IP, expose it with a zero-install SSH tunnel:

```
ssh -R 80:localhost:8080 nokey@localhost.run
```

localhost.run prints a public HTTPS URL. Clients hitting that URL are proxied through localhost, so traceweb reads their real IP from the `X-Forwarded-For` header that localhost.run injects automatically.

```
curl https://<tunnel-id>.lhr.life/
```

The code handles both cases transparently — `X-Forwarded-For` is used only when present.

## Files

```
main.c      entry point, argument parsing
http.c/.h   TCP server, thread-per-connection, X-Forwarded-For parsing
trace.c/.h  raw ICMP traceroute engine + /29 host discovery
render.c/.h HTML response builder
Makefile
```

## Notes

ICMP is rate-limited and filtered by many networks. Hops showing `* * *` are routers that drop ICMP TTL-exceeded replies, which is common on backbone and transit links.

The /29 host discovery is most informative when the client has a public IP (VPS, colocated server, no CGNAT). Consumer connections behind CGNAT show the carrier's gateway block rather than the client's actual neighbors.

## Experiment

Tested by running traceweb locally (behind Tiscali ISP, Italy), exposing it via `localhost.run`, then curling from `tilde.guru` — a public FreeBSD pubnix on Vultr.

**Route discovered (local machine → tilde.guru):**

```
hop  ip                  hostname                              rtt
---  ------------------  ------------------------------------  -------
  2  1.1.11.1            -                                     54 ms
  4  10.133.216.12       (Tiscali internal)                    43 ms
  5  10.133.222.21       (Tiscali internal)                    46 ms
  6  10.133.222.10       (Tiscali internal)                    33 ms
  7  94.32.133.25        clienti.tiscali.it                    38 ms
  8  212.222.63.81       ae1-56.cr4-mil3.ip4.gtt.net           40 ms
  9  141.136.106.174     ae2.cr2-ams13.ip4.gtt.net             53 ms
 10  154.14.36.78        ip4.gtt.net                           51 ms
 14  95.179.178.246      tilde.guru                           146 ms
```

Path: Tiscali Italia → GTT Milan → GTT Amsterdam → Vultr.

**Adjacent hosts discovered on tilde.guru's /29 (95.179.178.240/29):**

```
95.179.178.241   tahayem.tempurl.host
95.179.178.242   95.179.178.242.vultrusercontent.com
95.179.178.243   95.179.178.243.vultrusercontent.com
95.179.178.247   95.179.178.247.vultrusercontent.com
```

tilde.guru sits on a Vultr /29 block with at least three other live machines.
