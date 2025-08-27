# Deployment Strategy for Real-time PII Defense 

## Goal
Prevent leakage of sensitive PII data (phone, Aadhaar, UPI, passport, names, emails, addresses, etc.) from unmonitored APIs, logs, and web applications — without introducing noticeable latency.

---

## Proposed Deployment Architecture

###  API Gateway Plugin (Network Layer)
- Integrate the PII Detector as a **plugin/extension** to the API Gateway (e.g., Kong, NGINX, Envoy).  
- All inbound/outbound traffic passes through the gateway.  
- PII Detector inspects payloads in real-time:
  - Detects PII via regex + rule-based checks.  
  - Redacts/masks PII before logs or downstream systems receive it.  
- Advantage: Centralized enforcement, no code changes required in applications.



---

## Justification
- **Scalability** → Gateway plugin handles traffic globally 
- **Latency** → Regex + lightweight rule-based checks   
- **Cost-effectiveness** → Avoids rewriting application code; leverages existing infrastructure.  
- **Ease of integration** → Can be enabled at ingress/egress (gateway).  



