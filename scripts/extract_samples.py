#!/usr/bin/env python3
"""
Extract sample data from compressed Zeek JSON logs for testing.
This script creates smaller sample files for easier testing and development.
"""

import gzip
import json
import os
import sys
from pathlib import Path

def extract_samples(data_dir, output_dir, sample_size=1000):
    """
    Extract sample records from each Zeek JSON log type.
    
    Args:
        data_dir: Directory containing compressed Zeek JSON files
        output_dir: Directory to write sample files
        sample_size: Number of records to extract per log type
    """
    data_path = Path(data_dir)
    output_path = Path(output_dir)
    output_path.mkdir(exist_ok=True)
    
    for gz_file in data_path.glob("*.json.gz"):
        log_type = gz_file.stem.replace('.json', '')
        output_file = output_path / f"sample_{log_type}.json"
        
        print(f"Processing {gz_file.name} -> {output_file.name}")
        
        try:
            with gzip.open(gz_file, 'rt') as f_in:
                with open(output_file, 'w') as f_out:
                    count = 0
                    for line in f_in:
                        if count >= sample_size:
                            break
                        
                        try:
                            record = json.loads(line.strip())
                            if '_path' in record:
                                f_out.write(line)
                                count += 1
                            else:
                                print(f"Warning: Record missing _path field in {gz_file.name}")
                        except json.JSONDecodeError as e:
                            print(f"Warning: Invalid JSON in {gz_file.name}: {e}")
                            continue
                    
                    print(f"  Extracted {count} records")
                    
        except Exception as e:
            print(f"Error processing {gz_file.name}: {e}")
            continue

def analyze_log_structure(data_dir):
    """
    Analyze the structure of Zeek JSON logs to understand field distribution.
    
    Args:
        data_dir: Directory containing compressed Zeek JSON files
    """
    data_path = Path(data_dir)
    
    print("=== Zeek Log Structure Analysis ===\n")
    
    for gz_file in data_path.glob("*.json.gz"):
        log_type = gz_file.stem.replace('.json', '')
        print(f"Log Type: {log_type}")
        print(f"File: {gz_file.name}")
        
        try:
            with gzip.open(gz_file, 'rt') as f:
                sample_records = []
                for i, line in enumerate(f):
                    if i >= 5:  # Analyze first 5 records
                        break
                    try:
                        record = json.loads(line.strip())
                        sample_records.append(record)
                    except json.JSONDecodeError:
                        continue
                
                if sample_records:
                    all_fields = set()
                    for record in sample_records:
                        all_fields.update(record.keys())
                    
                    print(f"  Total fields: {len(all_fields)}")
                    print(f"  Key fields: {sorted(list(all_fields))[:10]}...")
                    
                    print(f"  Sample record:")
                    sample = sample_records[0]
                    for key in ['_path', 'ts', 'uid', 'id.orig_h', 'id.resp_h']:
                        if key in sample:
                            print(f"    {key}: {sample[key]}")
                    print()
                else:
                    print("  No valid records found\n")
                    
        except Exception as e:
            print(f"  Error: {e}\n")

def validate_data_quality(data_dir):
    """
    Validate the quality and consistency of Zeek JSON data.
    
    Args:
        data_dir: Directory containing compressed Zeek JSON files
    """
    data_path = Path(data_dir)
    
    print("=== Data Quality Validation ===\n")
    
    total_files = 0
    total_records = 0
    files_with_issues = 0
    
    for gz_file in data_path.glob("*.json.gz"):
        total_files += 1
        log_type = gz_file.stem.replace('.json', '')
        
        print(f"Validating {gz_file.name}...")
        
        file_records = 0
        missing_path = 0
        invalid_json = 0
        missing_timestamp = 0
        
        try:
            with gzip.open(gz_file, 'rt') as f:
                for line_num, line in enumerate(f, 1):
                    try:
                        record = json.loads(line.strip())
                        file_records += 1
                        
                        if '_path' not in record:
                            missing_path += 1
                        if 'ts' not in record:
                            missing_timestamp += 1
                            
                    except json.JSONDecodeError:
                        invalid_json += 1
                        
                    if line_num >= 10000:
                        break
            
            total_records += file_records
            
            print(f"  Records processed: {file_records}")
            if missing_path > 0:
                print(f"  Missing _path field: {missing_path}")
                files_with_issues += 1
            if missing_timestamp > 0:
                print(f"  Missing timestamp: {missing_timestamp}")
                files_with_issues += 1
            if invalid_json > 0:
                print(f"  Invalid JSON lines: {invalid_json}")
                files_with_issues += 1
            if missing_path == 0 and missing_timestamp == 0 and invalid_json == 0:
                print(f"  ✓ Data quality: GOOD")
            print()
                
        except Exception as e:
            print(f"  Error: {e}\n")
            files_with_issues += 1
    
    print(f"Summary:")
    print(f"  Total files: {total_files}")
    print(f"  Total records: {total_records}")
    print(f"  Files with issues: {files_with_issues}")
    print(f"  Data quality: {'GOOD' if files_with_issues == 0 else 'NEEDS ATTENTION'}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python extract_samples.py <command> [args]")
        print("Commands:")
        print("  extract <data_dir> <output_dir> [sample_size]")
        print("  analyze <data_dir>")
        print("  validate <data_dir>")
        sys.exit(1)
    
    command = sys.argv[1]
    
    if command == "extract":
        if len(sys.argv) < 4:
            print("Usage: python extract_samples.py extract <data_dir> <output_dir> [sample_size]")
            sys.exit(1)
        
        data_dir = sys.argv[2]
        output_dir = sys.argv[3]
        sample_size = int(sys.argv[4]) if len(sys.argv) > 4 else 1000
        
        extract_samples(data_dir, output_dir, sample_size)
        
    elif command == "analyze":
        if len(sys.argv) < 3:
            print("Usage: python extract_samples.py analyze <data_dir>")
            sys.exit(1)
        
        data_dir = sys.argv[2]
        analyze_log_structure(data_dir)
        
    elif command == "validate":
        if len(sys.argv) < 3:
            print("Usage: python extract_samples.py validate <data_dir>")
            sys.exit(1)
        
        data_dir = sys.argv[2]
        validate_data_quality(data_dir)
        
    else:
        print(f"Unknown command: {command}")
        sys.exit(1)
