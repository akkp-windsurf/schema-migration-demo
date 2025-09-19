# Cribl Zeek Demo Repository

This repository contains a complete demo setup for processing Zeek JSON logs through Cribl Stream and delivering them to both Splunk (CIM-normalized) and CrowdStrike Falcon LogScale.

## Dataset Overview

**Source**: [brimdata/zed-sample-data](https://github.com/brimdata/zed-sample-data) - Zeek JSON sample logs from WRCCDC traffic

**What it contains**:
- Real-world network traffic logs from the Western Regional Collegiate Cyber Defense Competition
- JSON-formatted Zeek logs created via the Zeek JSON Streaming Logs package
- Multiple log types including conn, dns, http, ssl/tls, files, and more
- Each log entry includes the crucial `_path` field for easy routing

## Data Structure

The Zeek JSON logs follow this structure:
```json
{
  "_path": "conn",
  "_write_ts": "2018-03-24T17:15:21.400275Z",
  "ts": "2018-03-24T17:15:21.255387Z",
  "uid": "CMwJl820SlYyy434c8",
  "id.orig_h": "10.164.94.120",
  "id.orig_p": 39681,
  "id.resp_h": "10.47.3.155",
  "id.resp_p": 3389,
  "proto": "tcp",
  "service": "ssl",
  ...
}
```

Key fields for routing and parsing:
- `_path`: Log type identifier (conn, dns, http, ssl, etc.)
- `_write_ts`: Write timestamp
- `ts`: Event timestamp
- `uid`: Unique connection identifier
- Protocol-specific fields vary by log type

## Available Log Types

| Log Type | File | Description | Sample Count |
|----------|------|-------------|--------------|
| conn | conn.json.gz | Connection logs | ~500K events |
| dns | dns.json.gz | DNS queries/responses | ~25K events |
| http | http.json.gz | HTTP transactions | ~75K events |
| ssl | ssl.json.gz | SSL/TLS handshakes | ~15K events |
| files | files.json.gz | File transfer logs | ~100K events |
| notice | notice.json.gz | Zeek notices/alerts | ~2K events |
| x509 | x509.json.gz | X.509 certificates | ~5K events |

## Cribl Stream Configuration

### 1. Data Ingestion
- **Input**: File monitor or HTTP endpoint
- **Format**: JSON lines (JSONL)
- **Routing Field**: `_path`

### 2. Routing Rules
```javascript
// Route by Zeek log type
_path == 'conn' -> conn_pipeline
_path == 'dns' -> dns_pipeline  
_path == 'http' -> http_pipeline
_path == 'ssl' -> ssl_pipeline
// Default catch-all
true -> zeek_default_pipeline
```

### 3. Sample Pipeline Configurations

#### Connection Logs Pipeline
- **Enrichment**: GeoIP lookup on source/destination IPs
- **Filtering**: Remove internal-to-internal connections (optional)
- **Field Mapping**: Normalize field names for downstream systems

#### DNS Pipeline  
- **Enrichment**: DNS reputation scoring
- **Filtering**: Remove routine queries (optional)
- **Alerting**: Flag suspicious domains

#### HTTP Pipeline
- **Enrichment**: URL categorization
- **PII Redaction**: Mask sensitive data in URIs
- **Compression**: Reduce payload size

## Splunk Integration

### Prerequisites
1. Install **TA-corelight_zeek** (Corelight-maintained Zeek TA)
2. Configure sourcetypes for JSON format

### Sourcetype Mapping
```conf
# props.conf
[bro:conn:json]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
KV_MODE = json
TIMESTAMP_FIELDS = ts
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%6N%Z

[bro:dns:json]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
KV_MODE = json
TIMESTAMP_FIELDS = ts
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%6N%Z

[bro:http:json]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
KV_MODE = json
TIMESTAMP_FIELDS = ts
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%6N%Z
```

### CIM Compliance
The TA automatically maps Zeek fields to Splunk CIM:
- **Network Traffic**: conn logs → Network_Traffic data model
- **DNS**: dns logs → Network_Resolution data model  
- **Web**: http logs → Web data model
- **Certificates**: x509 logs → Certificates data model

### Sample Searches
```spl
# Network connections by protocol
index=zeek sourcetype=bro:conn:json 
| stats count by proto, service 
| sort -count

# DNS queries to external domains
index=zeek sourcetype=bro:dns:json 
| where NOT match(query, "\.local$|\.internal$")
| stats count by query 
| sort -count

# HTTP traffic analysis
index=zeek sourcetype=bro:http:json 
| stats count by host, method, status_code
| sort -count
```

## CrowdStrike Falcon LogScale Integration

### Data Ingestion
1. **Ingest API**: Use LogScale's HTTP ingest endpoint
2. **Parser**: Built-in Zeek JSON parser or custom parser
3. **Repository**: Create dedicated repository for Zeek data

### Parser Configuration
```javascript
// LogScale parser for Zeek JSON
@timestamp := parseTimestamp("yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z'", field=ts)
| logtype := _path
| case {
    _path = "conn" | parseConn();
    _path = "dns" | parseDNS(); 
    _path = "http" | parseHTTP();
    * | parseDefault();
}
```

### Sample Queries
```javascript
// Connection analysis
_path = "conn" 
| groupBy([proto, service], function=count())
| sort(limit=10, by=_count, reverse=true)

// DNS threat hunting
_path = "dns"
| regex("query", regex="\.(tk|ml|ga|cf)$", field=suspicious_tld)
| suspicious_tld = true

// HTTP anomaly detection  
_path = "http"
| status_code >= 400
| groupBy([host, status_code], function=count())
```

## Getting Started

### 1. Extract Sample Data
```bash
# Extract a subset of logs for testing
cd data/
gunzip -c conn.json.gz | head -1000 > sample_conn.json
gunzip -c dns.json.gz | head -500 > sample_dns.json  
gunzip -c http.json.gz | head -500 > sample_http.json
```

### 2. Test with Cribl
1. Configure file monitor input pointing to extracted JSON files
2. Set up routing rules based on `_path` field
3. Configure outputs for Splunk and LogScale
4. Test data flow end-to-end

### 3. Validate in Splunk
```spl
index=zeek | stats count by sourcetype, _path
```

### 4. Validate in LogScale
```javascript
#repo = zeek | stats count() by _path
```

## Data Characteristics

- **Time Range**: March 24, 2018 (single day of traffic)
- **Network**: Mixed internal/external traffic
- **Protocols**: TCP, UDP, ICMP
- **Services**: HTTP, HTTPS, DNS, SSH, RDP, and more
- **File Size**: ~65MB compressed, ~500MB uncompressed
- **Event Count**: ~750K total events across all log types

## Use Cases

1. **Security Monitoring**: Detect suspicious network activity
2. **Threat Hunting**: Search for IOCs across multiple data sources  
3. **Compliance**: Network traffic auditing and reporting
4. **Performance Analysis**: Network utilization and bottlenecks
5. **Incident Response**: Correlate events across log types

## Support

For questions about:
- **Zeek logs**: [Zeek Documentation](https://docs.zeek.org/)
- **Cribl Stream**: [Cribl Documentation](https://docs.cribl.io/)
- **Splunk TA**: [TA-corelight_zeek on Splunkbase](https://splunkbase.splunk.com/app/5446/)
- **LogScale**: [CrowdStrike LogScale Documentation](https://library.humio.com/)

## License

This demo uses public sample data from the brimdata/zed-sample-data repository. Please refer to their license terms for usage restrictions.
