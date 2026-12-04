# ML contract status

## Source of truth

Backend client: `POST ${ML_SERVICE_URL}/predict`  
ML implementation: `machine_learning/ndr_ml/api.py` (FastAPI, model v2).

- Request: `{ "flows": [ { "flow_id", addresses, ports, protocol, counters, tcp_flags } ] }`
- Response: `{ "predictions": [ { "flow_id", "probabilities": { Normal, PortScan, DDoS, BruteForce } } ] }`
- Probabilities: finite, each in `[0,1]`, sum within `±0.02` of `1`
- Each `flow_id` in the response must belong to the request set (no unexpected IDs)
- Extra ML fields (`predicted_class`, `ml_confidence`, `anomaly_indicators`) are ignored by Backend

## Live confirmation

Workspace contains the trained artifact `machine_learning/models/ndr_classifier_v2.joblib`
and the FastAPI service. HTTP contract matches Go types in `internal/integrations/ml`.

Semantic caveat: model was trained on CICIDS2017-derived features; live Sensor
byte/direction semantics may differ. See `ML_INTEGRATION_AUDIT.md`.

## Degradation

- Empty `ML_SERVICE_URL` or `ML_ENABLED=false`: backend starts; scoring is skipped; flows still persist.
- ML timeout / HTTP 503 / invalid JSON / invalid probabilities: logged
  (`ml_predict_failed`); saved flows are kept; predictions are **not** fabricated;
  no incident is created from a missing ML answer.
