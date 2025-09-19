# Getting Started with the Cribl Zeek Demo

This guide will walk you through setting up and testing the Zeek JSON log processing pipeline with Cribl Stream, Splunk, and CrowdStrike Falcon LogScale.

## Quick Start

### 1. Extract Sample Data
```bash
# Extract smaller sample files for testing (500 records each)
python3 scripts/extract_samples.py extract data/ samples/ 500

# Or extract larger samples for more comprehensive testing
python3 scripts/extract_samples.py extract data/ samples/ 5000
```

### 2. Verify Data Structure
```bash
# Analyze the log structure
python3 scripts/extract_samples.py analyze data/

# Validate data quality
python3 scripts/extract_samples.py validate data/
```

### 3. Test with Sample Data
```bash
# View sample connection logs
head -5 samples/sample_conn.json | jq .

# View sample DNS logs  
head -5 samples/sample_dns.json | jq .

# View sample HTTP logs
head -5 samples/sample_http.json | jq .
```

## Cribl Stream Setup

### Step 1: Configure Data Input
1. **File Monitor Input**:
   - Path: `/path/to/zeek-demo/samples/*.json`
   - Format: JSON Lines (JSONL)
   - Parsing: Auto-detect JSON

2. **HTTP Input** (Alternative):
   - Port: 8080
   - Format: JSON
   - Authentication: Optional

### Step 2: Create Routing Rules
Import the routing configuration from `configs/cribl-routes.yml`:

```yaml
# Basic routing by log type
_path == 'conn' -> conn_pipeline
_path == 'dns' -> dns_pipeline  
_path == 'http' -> http_pipeline
```

### Step 3: Configure Pipelines
Each log type should have its own pipeline for specific processing:

- **Connection Pipeline**: GeoIP enrichment, internal traffic filtering
- **DNS Pipeline**: Threat intelligence lookup, suspicious domain detection
- **HTTP Pipeline**: URL categorization, PII redaction

### Step 4: Set Up Outputs
Configure outputs for your target systems:
- **Splunk HEC**: For CIM-normalized data
- **LogScale HTTP**: For LogScale ingestion
- **S3**: For archival storage

## Splunk Integration

### Step 1: Install Zeek TA
```bash
# Download and install TA-corelight_zeek from Splunkbase
# Or use the provided props.conf configuration
```

### Step 2: Configure Sourcetypes
Copy `configs/splunk-props.conf` to your Splunk configuration:
```bash
cp configs/splunk-props.conf $SPLUNK_HOME/etc/apps/TA-corelight_zeek/local/props.conf
```

### Step 3: Test Data Ingestion
```spl
# Verify data is being indexed correctly
index=zeek | stats count by sourcetype, _path | sort -count

# Test CIM compliance
| datamodel Network_Traffic search | head 100

# Sample searches
index=zeek sourcetype=bro:conn:json 
| stats count by proto, service 
| sort -count
```

## LogScale Integration

### Step 1: Create Repository
1. Create a new repository in LogScale for Zeek data
2. Configure retention and parsing settings

### Step 2: Set Up Parser
Use the parser configurations from `configs/logscale-parser.txt`:
```javascript
@timestamp := parseTimestamp("yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z'", field=ts)
| logtype := _path
```

### Step 3: Test Queries
```javascript
// Verify data ingestion
#repo = zeek | stats count() by _path

// Connection analysis
_path = "conn" 
| groupBy([proto, service], function=count())
| sort(limit=10, by=_count, reverse=true)

// DNS threat hunting
_path = "dns"
| regex("query", regex="\.(tk|ml|ga|cf)$", field=suspicious_tld)
| suspicious_tld = true
```

## Data Overview

### Available Log Types
- **conn**: Network connections (500K+ events)
- **dns**: DNS queries/responses (25K+ events)
- **http**: HTTP transactions (75K+ events)
- **ssl**: SSL/TLS handshakes (15K+ events)
- **files**: File transfers (100K+ events)
- **notice**: Zeek alerts (2K+ events)
- **x509**: X.509 certificates (5K+ events)

### Key Fields for Routing
- `_path`: Log type identifier
- `ts`: Event timestamp
- `uid`: Unique connection identifier
- `id.orig_h`: Source IP address
- `id.resp_h`: Destination IP address

### Sample Event Structure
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
  "duration": 0.004266,
  "orig_bytes": 97,
  "resp_bytes": 19,
  "conn_state": "RSTR"
}
```

## Troubleshooting

### Common Issues
1. **Missing _path field**: Ensure you're using the zeek-json data, not other formats
2. **Timestamp parsing**: Use the correct timestamp format for your system
3. **Large file sizes**: Use sample data for initial testing

### Validation Commands
```bash
# Check for required fields
zcat data/conn.json.gz | head -1 | jq 'has("_path") and has("ts") and has("uid")'

# Verify JSON structure
zcat data/dns.json.gz | head -5 | jq empty

# Count events by type
for file in data/*.json.gz; do
  echo "$(basename $file): $(zcat $file | wc -l) events"
done
```

### Performance Tips
- Start with sample data (500-1000 events per type)
- Use compression for large datasets
- Implement proper indexing in your target systems
- Monitor pipeline performance and adjust as needed

## Next Steps
1. Test the complete pipeline with sample data
2. Gradually increase data volume
3. Implement monitoring and alerting
4. Customize parsing rules for your environment
5. Set up automated data ingestion
