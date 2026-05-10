# traceweb

A web server in C that traceroutes back to every visitor and scans their adjacent subnet, serving the results as an HTML page.

The point is to demonstrate that any web server with raw socket access can silently map the network path to a client — exposing ISP infrastructure, geographic routing, and neighboring hosts on the same IP block — using only information volunteered by the TCP connection.

## How it works

When a browser hits `GET /`, the server:

1. Reads the client IP from the accepted TCP connection (or `X-Forwarded-For` if behind a proxy/tunnel)
2. Fires ICMP echo probes with TTL=1, 2, ..., N toward that IP
3. Collects ICMP Time Exceeded replies to reconstruct each hop
4. Scans the /29 subnet around the client IP for live hosts via ICMP echo
5. Returns an HTML page with the full route map and discovered neighbors

Traceroute and host discovery run in parallel threads per connection. The browser user receives a normal HTTP response; they have no indication the server performed any of this.

## What it reveals

- The client's ISP (reverse DNS on the first public hop)
- Full routing path with per-hop RTT
- Which datacenter or IXP the traffic transits
- Live hosts on the client's /29 subnet block (useful when the client has a public IP, e.g. a VPS or colocated server)

## Requirements

- Linux
- `CAP_NET_RAW` on the binary (or run as root)
- GCC, pthreads

## Build

```
make
sudo setcap cap_net_raw+ep ./traceweb
```

`setcap` must be re-applied after every recompile since linking replaces the inode and clears capabilities.

## Run

```
./traceweb           # listens on :8080
./traceweb 9090      # custom port
```

Logs each connection and prints hop count and discovery results to stdout.

## Experiment

Tested by running traceweb on a local machine in Italy (Tiscali ISP), exposing it via a `localhost.run` SSH tunnel, then curling from `tilde.guru` (a public FreeBSD pubnix).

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

Path: Tiscali Italia → GTT Milan → GTT Amsterdam → Vultr (tilde.guru host).

**Adjacent hosts on tilde.guru's /29 (95.179.178.240/29):**

```
95.179.178.241   tahayem.tempurl.host
95.179.178.242   95.179.178.242.vultrusercontent.com
95.179.178.243   95.179.178.243.vultrusercontent.com
95.179.178.247   95.179.178.247.vultrusercontent.com
```

tilde.guru is on a Vultr VPS block. The /29 contains at least three other live machines, one with a meaningful hostname.

## Files

```
main.c      entry point, argument parsing
http.c/.h   TCP server, thread-per-connection, X-Forwarded-For parsing
trace.c/.h  raw ICMP traceroute engine + /29 host discovery
render.c/.h HTML response builder
Makefile
```

## Notes

The tunnel setup (localhost.run) routes traffic through a proxy, so the TCP source IP seen by accept() is 127.0.0.1. The real client IP is recovered from the `X-Forwarded-For` header injected by the tunnel. On a server with a public IP, no tunnel is needed and the source IP from accept() is used directly.

ICMP is rate-limited and filtered by many networks. Hops showing `* * *` are routers that drop ICMP TTL-exceeded replies, which is common on backbone links.
