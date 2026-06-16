# Seed Data Summary

## ✅ Status: FULLY FUNCTIONAL

The seed script is now working perfectly with proper cleanup and idempotency.

## 🔧 Fixes Applied

1. **Import Fix**: Added `from sqlalchemy import text` to handle raw SQL queries
2. **Cleanup Logic**: Added deletion of existing demo data before insertion using JSONB field checks
3. **Idempotency**: Script can now be run multiple times without errors

## 📊 Demo Data Created

The seed script creates the following demo records:

| Table | Count | Description |
|-------|-------|-------------|
| http_request | 5 | Sample HTTP requests (GET/POST) |
| http_response | 5 | Corresponding responses (200/403) |
| security_event | 3 | Injection attempts and suspicious patterns |
| alert | 3 | Alerts (HIGH/MEDIUM severity, OPEN/ACKNOWLEDGED) |
| session_profile | 1 | Session tracking profile |
| entity_risk | 1 | IP risk profile |
| attack_chain | 1 | Multi-stage attack chain |
| attack_chain_stage | 3 | RECONNAISSANCE → EXPLOITATION → COLLECTION |
| response_action_log | 1 | Automated response action |
| blocked_entity | 1 | Blocked IP entity |
| model_artifact | 1 | XGBoost attack detector v1.0.0 (ACTIVE) |
| model_metric | 3 | Model performance metrics (accuracy, precision, recall) |
| analyst_feedback | 1 | TRUE_POSITIVE feedback on alert |
| training_run | 1 | Completed training run |
| system_setting | 2 | Configuration settings |
| audit_log | 1 | Block action audit entry |

## 🎯 Key Features

- **Idempotent**: Can be run multiple times safely
- **Realistic Data**: Includes attack chains, risk scores, and relationships
- **Complete Coverage**: Seeds all major tables with interconnected data
- **Easy Cleanup**: All demo data tagged with `{"demo": true}` in metadata/details fields

## 🚀 Usage

```bash
# Run from project root
docker compose exec backend python -m app.scripts.seed_demo_data

# Expected output:
# 🌱 Seeding demo data...
# 🧹 Cleaned existing demo data
# ✅ Demo data seeded successfully!
```

## 🔍 Verification Queries

```sql
-- Count all demo records
SELECT 'http_request' as table_name, COUNT(*) FROM http_request WHERE metadata->>'demo' = 'true'
UNION ALL
SELECT 'alert', COUNT(*) FROM alert WHERE details->>'demo' = 'true';

-- View attack chain with stages
SELECT ac.title, acs.stage, acs.stage_number, acs.confidence 
FROM attack_chain ac 
JOIN attack_chain_stage acs ON ac.id = acs.attack_chain_id 
ORDER BY acs.stage_number;

-- View model with metrics
SELECT ma.model_name, ma.version, mm.metric_name, mm.metric_value 
FROM model_artifact ma 
JOIN model_metric mm ON ma.id = mm.model_id;
```

## 📝 Data Relationships

```
http_request (5)
    ├── http_response (5)
    ├── security_event (3)
    └── alert (3)
            └── analyst_feedback (1)

attack_chain (1)
    └── attack_chain_stage (3)

model_artifact (1)
    ├── model_metric (3)
    └── training_run (1)

entity_risk (1)
blocked_entity (1)
response_action_log (1)
session_profile (1)
system_setting (2)
audit_log (1)
```

## ✨ Next Steps

The database is now populated with demo data for:
- Testing API endpoints
- Developing the frontend dashboard
- Validating detection pipelines
- Training ML models
- Testing correlation engine

---

**Last Updated**: 2026-06-16
**Status**: ✅ All errors resolved - Fully functional
