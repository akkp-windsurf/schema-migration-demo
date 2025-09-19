# Zeek JSON Data Dictionary

This document describes the structure and fields available in the Zeek JSON sample data.

## Common Fields

All Zeek log types share these common fields:

| Field | Type | Description |
|-------|------|-------------|
| `_path` | string | Log type identifier (conn, dns, http, etc.) |
| `_write_ts` | timestamp | When the log was written by Zeek |
| `ts` | timestamp | Event timestamp (ISO 8601 format) |
| `uid` | string | Unique connection identifier |

## Connection Logs (`_path = "conn"`)

Network connection summary information.

| Field | Type | Description |
|-------|------|-------------|
| `id.orig_h` | ip | Source IP address |
| `id.orig_p` | port | Source port |
| `id.resp_h` | ip | Destination IP address |
| `id.resp_p` | port | Destination port |
| `proto` | string | Protocol (tcp, udp, icmp) |
| `service` | string | Service detected (http, ssh, ssl, etc.) |
| `duration` | interval | Connection duration in seconds |
| `orig_bytes` | count | Bytes sent by originator |
| `resp_bytes` | count | Bytes sent by responder |
| `conn_state` | string | Connection state (SF, REJ, RSTR, etc.) |
| `local_orig` | bool | True if originator is local |
| `local_resp` | bool | True if responder is local |
| `missed_bytes` | count | Missed bytes in connection |
| `history` | string | Connection state history |
| `orig_pkts` | count | Packets sent by originator |
| `resp_pkts` | count | Packets sent by responder |

## DNS Logs (`_path = "dns"`)

DNS query and response information.

| Field | Type | Description |
|-------|------|-------------|
| `id.orig_h` | ip | Source IP address |
| `id.orig_p` | port | Source port |
| `id.resp_h` | ip | DNS server IP |
| `id.resp_p` | port | DNS server port (usually 53) |
| `proto` | string | Protocol (udp, tcp) |
| `trans_id` | count | DNS transaction ID |
| `rtt` | interval | Round trip time |
| `query` | string | DNS query name |
| `qclass` | count | Query class |
| `qclass_name` | string | Query class name (C_INTERNET) |
| `qtype` | count | Query type |
| `qtype_name` | string | Query type name (A, AAAA, MX, etc.) |
| `rcode` | count | Response code |
| `rcode_name` | string | Response code name (NOERROR, NXDOMAIN) |
| `AA` | bool | Authoritative answer |
| `TC` | bool | Truncated response |
| `RD` | bool | Recursion desired |
| `RA` | bool | Recursion available |
| `Z` | count | Reserved field |
| `answers` | vector | DNS response answers |
| `TTLs` | vector | Time-to-live values |
| `rejected` | bool | Query was rejected |

## HTTP Logs (`_path = "http"`)

HTTP request and response information.

| Field | Type | Description |
|-------|------|-------------|
| `id.orig_h` | ip | Client IP address |
| `id.orig_p` | port | Client port |
| `id.resp_h` | ip | Server IP address |
| `id.resp_p` | port | Server port |
| `trans_depth` | count | Transaction depth |
| `method` | string | HTTP method (GET, POST, etc.) |
| `host` | string | HTTP Host header |
| `uri` | string | Request URI |
| `referrer` | string | HTTP Referer header |
| `version` | string | HTTP version |
| `user_agent` | string | User-Agent header |
| `origin` | string | Origin header |
| `request_body_len` | count | Request body length |
| `response_body_len` | count | Response body length |
| `status_code` | count | HTTP status code |
| `status_msg` | string | HTTP status message |
| `info_code` | count | Informational response code |
| `info_msg` | string | Informational response message |
| `tags` | set | HTTP-specific tags |
| `username` | string | Username from authentication |
| `password` | string | Password from authentication |
| `proxied` | set | Proxy information |
| `resp_fuids` | vector | Response file UIDs |
| `resp_mime_types` | vector | Response MIME types |

## SSL/TLS Logs (`_path = "ssl"`)

SSL/TLS handshake information.

| Field | Type | Description |
|-------|------|-------------|
| `id.orig_h` | ip | Client IP address |
| `id.orig_p` | port | Client port |
| `id.resp_h` | ip | Server IP address |
| `id.resp_p` | port | Server port |
| `version` | string | SSL/TLS version |
| `cipher` | string | Cipher suite |
| `curve` | string | Elliptic curve |
| `server_name` | string | Server name (SNI) |
| `resumed` | bool | Session was resumed |
| `last_alert` | string | Last SSL alert |
| `next_protocol` | string | Next protocol (ALPN) |
| `established` | bool | Handshake established |
| `cert_chain_fuids` | vector | Certificate chain file UIDs |
| `client_cert_chain_fuids` | vector | Client certificate chain UIDs |
| `subject` | string | Certificate subject |
| `issuer` | string | Certificate issuer |
| `client_subject` | string | Client certificate subject |
| `client_issuer` | string | Client certificate issuer |

## File Transfer Logs (`_path = "files"`)

File transfer and analysis information.

| Field | Type | Description |
|-------|------|-------------|
| `fuid` | string | File unique identifier |
| `id.orig_h` | ip | Source IP address |
| `id.orig_p` | port | Source port |
| `id.resp_h` | ip | Destination IP address |
| `id.resp_p` | port | Destination port |
| `source` | string | Source of file (HTTP, SMTP, etc.) |
| `depth` | count | Depth of file in connection |
| `analyzers` | set | File analyzers applied |
| `mime_type` | string | MIME type |
| `filename` | string | Filename |
| `duration` | interval | Time to transfer file |
| `local_orig` | bool | Originator is local |
| `is_orig` | bool | File sent by originator |
| `seen_bytes` | count | Bytes seen |
| `total_bytes` | count | Total file size |
| `missing_bytes` | count | Missing bytes |
| `overflow_bytes` | count | Overflow bytes |
| `timedout` | bool | Transfer timed out |
| `parent_fuid` | string | Parent file UID |
| `md5` | string | MD5 hash |
| `sha1` | string | SHA1 hash |
| `sha256` | string | SHA256 hash |
| `extracted` | string | Extracted file path |

## Notice/Alert Logs (`_path = "notice"`)

Zeek notices and alerts.

| Field | Type | Description |
|-------|------|-------------|
| `id.orig_h` | ip | Source IP address |
| `id.orig_p` | port | Source port |
| `id.resp_h` | ip | Destination IP address |
| `id.resp_p` | port | Destination port |
| `fuid` | string | File UID if applicable |
| `file_mime_type` | string | File MIME type |
| `file_desc` | string | File description |
| `proto` | string | Protocol |
| `note` | string | Notice type |
| `msg` | string | Notice message |
| `sub` | string | Sub-message |
| `src` | addr | Source address |
| `dst` | addr | Destination address |
| `p` | port | Port |
| `n` | count | Count |
| `peer_descr` | string | Peer description |
| `actions` | set | Actions taken |
| `email_dest` | set | Email destinations |
| `suppress_for` | interval | Suppression interval |
| `remote_location.country_code` | string | Country code |
| `remote_location.region` | string | Region |
| `remote_location.city` | string | City |
| `remote_location.latitude` | double | Latitude |
| `remote_location.longitude` | double | Longitude |

## X.509 Certificate Logs (`_path = "x509"`)

X.509 certificate information.

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Certificate identifier |
| `certificate.version` | count | Certificate version |
| `certificate.serial` | string | Serial number |
| `certificate.subject` | string | Subject DN |
| `certificate.issuer` | string | Issuer DN |
| `certificate.not_valid_before` | time | Valid from date |
| `certificate.not_valid_after` | time | Valid until date |
| `certificate.key_alg` | string | Key algorithm |
| `certificate.sig_alg` | string | Signature algorithm |
| `certificate.key_type` | string | Key type |
| `certificate.key_length` | count | Key length |
| `certificate.exponent` | string | Public key exponent |
| `certificate.curve` | string | Elliptic curve |
| `san.dns` | vector | Subject alternative names (DNS) |
| `san.uri` | vector | Subject alternative names (URI) |
| `san.email` | vector | Subject alternative names (email) |
| `san.ip` | vector | Subject alternative names (IP) |
| `basic_constraints.ca` | bool | Certificate authority flag |
| `basic_constraints.path_len` | count | Path length constraint |

## Data Types

- **string**: Text data
- **count**: Non-negative integer
- **int**: Signed integer  
- **double**: Floating point number
- **bool**: Boolean (true/false)
- **time**: Timestamp
- **interval**: Time duration
- **addr/ip**: IP address
- **port**: Port number
- **vector**: Array of values
- **set**: Set of unique values

## Timestamp Format

All timestamps use ISO 8601 format with microsecond precision:
```
YYYY-MM-DDTHH:MM:SS.ssssssZ
```

Example: `2018-03-24T17:15:21.255387Z`

## IP Address Ranges in Dataset

The sample data contains traffic from the WRCCDC network with these IP ranges:
- **Internal**: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
- **External**: Various public IP addresses

## Common Values

### Connection States (`conn_state`)
- **SF**: Normal SYN/FIN completion
- **REJ**: Connection rejected
- **RSTR**: Connection reset
- **S0**: SYN sent, no response
- **S1**: SYN/ACK sent, no response

### Protocols (`proto`)
- **tcp**: Transmission Control Protocol
- **udp**: User Datagram Protocol
- **icmp**: Internet Control Message Protocol

### Services (`service`)
- **http**: HTTP web traffic
- **https/ssl**: HTTPS/SSL encrypted web traffic
- **dns**: Domain Name System
- **ssh**: Secure Shell
- **smtp**: Simple Mail Transfer Protocol
- **ftp**: File Transfer Protocol
