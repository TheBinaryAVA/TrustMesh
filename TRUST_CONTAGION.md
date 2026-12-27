# Trust Contagion

**Module:** `backend/app/incidents/service.py`  
**Endpoint:** `POST /api/incidents/simulate` (strictly read-only)

## Bounded Graph Traversal
Performs BFS traversal up to `max_depth` over real stored database relationships:
- `NetworkEdge` (verified task collaborations/delegations)
- `Task` & `TaskStep` dependency links
- `TrustReceipt` records downstream of compromised agent outputs

## Node Classifications
- `COMPROMISED`: Directly identified malicious/compromised agent (`hop_distance = 0`).
- `UNDER_REVIEW`: 1-hop downstream consumer of compromised agent outputs. **Not automatically penalized.**
- `POTENTIALLY_EXPOSED`: 2-hop downstream consumer of exposed outputs. **Not automatically penalized.**
- `UNAFFECTED`: No downstream dependency path from compromised agent.
- `CONTAINED`: Compromised agent isolated by Trust Firewall.
- `RECOVERED`: Remediated agent placed in `LIMITED` probation.

## Safety Guarantee
Simulation mode (`POST /api/incidents/simulate`) returns `mutated_state: false` and **never** alters trust scores, revocations, receipts, or policies.
