# TrackMe - Server side http/tls tracking demo in go

TrackMe is a custom, low-level http/1 and h2 server, that responds with the fine details about the request made.

It returns the ja3, akamai h2 fingerprint, header + header order, h2 frames, and much more.

## Generating the certificates and config

You first need to generate the certificate.pem and the key.pem files.

```bash
$ mkdir certs
$ openssl req -x509 -newkey rsa:4096 -keyout certs/key.pem -out certs/chain.pem -sha256 -days 365 -nodes
```

Then, you need to copy the example config (and maybe edit it)

```bash
$ cp config.example.json config.json
$ nano config.json
...
```

## Running it (Docker)

```bash
$ docker build -t "trackme:Dockerfile" .
$ docker run -p 80:80 -p 443:443 "trackme:Dockerfile"
```

## Running it (Without Docker)

You can build a binary by running `go build -o TrackMe cmd/main.go`

After that, just run the binary (`sudo ./TrackMe`)

## Different fingerprints

The site returns 3 different fingerprints: the [JA3](https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/), a TLS fingerprint, an HTTP/2 ["akamai-fingerprint"](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf) (Only works on HTTP/2 connections) and my own custom "PeetPrint".

### Custom Fingerprint ("PeetPrint")

I wanted to extend JA3, so I created my own TLS fingerprint algorithm. It's better suited for fingerprinting TLS1.3 connections, because [JA3 doesn't really do that well](https://github.com/salesforce/ja3/issues/78), and has more datapoints. The design is inspired by the http/2 fingerprint proposed by akamai.

It looks like this:

```
supported-tls-versions|supported-protocols|supported-groups|supported-signature-algorithms|psk-key-exchange-mode|certificate-compression-algorithms|cipher-suites|sorted-extensions
```

"-" is used as the separator.

**supported-tls-versions**: Separated list of supported TLS versions as sent in the `supported_versions` extension.

**supported-protocols**: Separated list of supported HTTP versions as sent in the `application_layer_protocol_negotiation` extension. http/1.0 => 1.0, http/1.1 => 1.1, http/2 => 2

**supported-groups**: Separated list of supported elliptic curve groups as sent in the `supported_groups` extension.

**supported-signature-algorithms**: Separated list of supported signature algorithms as sent in the `signature_algorithms` extension.

**psk-key-exchange-mode** The PSK key exchange mode as specified in the `psk_key_exchange_modes` extension. Usually 0 or 1.

**certificate-compression-algorithms** Separated list of the certificate compression algorithms as sent in the `compress_certificate` extension.

**cipher-suites**: Separated list of the supported cipher suites.

**sorted-extensions**: Sorted list of the supported extensions. (Sorted because of order randomization used by chrome)

All TLS GREASE values must be replaced with "GREASE".

That means, a fingerprint could look something like this:

```
GREASE-772-771|2-1.1|GREASE-29-23-24|1027-2052-1025-1283-2053-1281-2054-1537|1|2|GREASE-4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53|GREASE-0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-GREASE-21-41
```

### QUIC and HTTP/3

Over HTTP/3, `http3.quic` describes the client's first packets: the header of its first Initial packet, and each packet with its frames, size, UDP datagram, ECN marking and arrival time. Two fingerprints sum them up.

**quic.fingerprint**

```
version|dcid-length,scid-length|first-packet-number|first-datagram-size|first-flight-frame-types|packet-number-spaces
```

The first flight is the Initial packets the client sent before it heard from the server. Its frame types are sorted, since some clients shuffle and split them. `packet-number-spaces` is `shared` when the client numbers all its packets with one counter and `separate` when it counts per packet number space. For example:

```
v1|8,0|1|1250|CRYPTO,PADDING,PING|shared
```

**http3.stream_fingerprint**

```
unidirectional-stream-types|control-stream-frame-types|qpack-huffman
```

Stream and frame types are numbers, and reserved GREASE types are replaced with "GREASE". The control stream only shows the frames that arrived before the request was answered. `qpack-huffman` says when the client Huffman-codes header strings: `all`, `none` or `if_shorter`. It is `mixed` if the choices fit none of these, and `undetermined` if they fit more than one, for example when Huffman coding made every string shorter. `http3.qpack` lists how each header field was encoded.

### ClientHello layout

`tls.records` lists the first TLS records the client sent (type, version and length), and `tcpip.segments` lists its first TCP segments with data (stream offset, length, PSH flag, arrival time and retransmissions), when the TCP capture is on. `tls.client_hello_layout` combines them:

```json
"client_hello_layout": {
  "records": [1976],
  "segments": [1448, 533],
  "sni_split_by_record": false,
  "sni_split_by_segment": false
}
```

Browsers write the ClientHello as one record in one write, so it arrives in as few segments as the MSS allows. A ClientHello in several records, a tiny first segment, or a record or segment boundary inside the server name points to a tool that splits it on purpose to get past DPI.

### HPACK

Over HTTP/2, `http2.hpack` describes how the client encoded its request headers (RFC 7541 6). Clients differ in when they use Huffman coding, which fields they add to the dynamic table, and which they mark never-indexed. For example, Chrome sends `:path` without indexing unless it is `/`, Go adds it to the table, and nghttp2 (curl, Node) marks short cookies and `authorization` never-indexed.

**hpack.fingerprint**

```
huffman|one-letter-per-field
```

`huffman` is as for QPACK above. The letters are `i` indexed, `a` added to the dynamic table, `n` not indexed, `v` never indexed, and `t` for a dynamic table size update. For example, Chrome loading `/favicon.ico`:

```
if_shorter|iainaaaaaaaaaaaa
```

## API endpoints

The site exposes a lot of different API endpoints.

### /api/all

Returns all of the collected data about a request

When packet capture is enabled with `device`, `tcpip` also contains the initial
inbound TCP SYN as `tcp_syn` and a raw p0f-format signature as
`p0f`.

`timing` compares the kernel's TCP round trip time with the time the client
takes to answer the server's TLS flight (`tls_rtt_ms`). A TCP-terminating proxy
answers TCP itself, so through one the TLS reply arrives much later and
`proxy_suspected` is set. The TCP side (and the verdict) is Linux-only.

### /api/tls

Returns only the TLS data

### /api/clean

Returns only the different fingerprints (akamai-fp+ja3)

### /api/request-count

Returns the total request count the database captured. Only works when connected to a database.

### /api/search-ja3

Param: `?by=<ja3>`

Returns the most seen other identifiers (user-agent, h2, peetprint) that were seen together with this identifier. Only works when connected to a database.

### /api/search-h2

Param: `?by=<akamai-fp>`

Returns the most seen other identifiers (user-agent, JA3, peetprint) that were seen together with this identifier. Only works when connected to a database.

### /api/search-peetprint

Param: `?by=<peetprint>`

Returns the most seen other identifiers (user-agent, h2, JA3) that were seen together with this identifier. Only works when connected to a database.

## Docker

You can also run the server in a docker container using docker-compose.

```bash
# generate certs and update your config.json
docker-compose up --build
# visit https://localhost/api/all
```

## TLS & HTTP2 fingerprinting resources

- [TLS 1.3, every byte explained](https://tls13.xargs.org/)
- [Ja3 explanation - Salesforce](https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/)
- ["A very simple article about TLS."](https://kronoz.dev/articles/tls)
- [State of TLS fingerprinting - fastly](https://www.fastly.com/blog/the-state-of-tls-fingerprinting-whats-working-what-isnt-and-whats-next)
- [TLS fingerprinting - lwthiker](https://lwthiker.com/networks/2022/06/17/tls-fingerprinting.html)
- [HTTP2 Explained - haxx.se](https://http2-explained.haxx.se/en/part1)
- [Akamai - HTTP2 fingerprinting](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf)
- [Fingerprinting HTTP2 - privacycheck.sec.lrz.de](https://privacycheck.sec.lrz.de/passive/fp_h2/fp_http2.html)
- [HTTP2 Fingerprinting](https://lwthiker.com/networks/2022/06/17/http2-fingerprinting.html)

- [TCP fingerprinting wikipedia](https://en.wikipedia.org/wiki/TCP/IP_stack_fingerprinting) (The german version is better)
- [TCP/IP stack fingerprinting](https://en-academic.com/dic.nsf/enwiki/868408) (lots of other links)
