"""Datasets README"""

# Training Datasets

This directory contains datasets for training and evaluating ML models.

## Structure

- `raw/` - Original dataset files
- `processed/` - Cleaned and processed datasets ready for training

## Supported Datasets

### 1. CSIC 2010 HTTP Dataset
- Source: http://www.isi.si/csic/data/
- Includes: HTTP requests with labeled attacks
- Format: Plain HTTP logs

### 2. CICIDS2017 Dataset
- Source: https://www.unb.ca/cic/datasets/ids-2017.html
- Includes: Network flows with attack labels
- Format: CSV

### 3. Application-Native Logs
- Source: System HTTP request logs
- Format: JSON/CSV

## Placement

```
datasets/
├── raw/
│   ├── CSIC2010/
│   │   ├── normalRequests.txt
│   │   └── loggedInUsers/
│   ├── CICIDS2017/
│   │   ├── Monday-WorkingHours.pcap_ISCX.csv
│   │   └── ...other days...
│   └── app_requests.jsonl
└── processed/
    ├── csic_2010_processed.pkl
    ├── cicids2017_processed.pkl
    └── combined_processed.pkl
```

## Feature Compatibility

**Note**: CSIC2010 and app logs use HTTP-level features, while CICIDS2017 uses network-flow features. Models trained on one dataset type may not perform well on another. We maintain separate model families for each dataset type.

## Processing

Run dataset processing in Phase 6:

```bash
python -m app.ml.datasets.processor
```

This will:
1. Validate format
2. Normalize features
3. Handle missing values
4. Create train/val/test splits
5. Save processed files
