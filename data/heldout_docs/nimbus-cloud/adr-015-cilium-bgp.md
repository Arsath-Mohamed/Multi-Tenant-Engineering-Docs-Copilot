# ADR-015: Cilium ECMP BGP Peering Policy

Worker nodes announce `/24` pod CIDRs to top-of-rack leaf switches over `ASN 65012` using `CiliumBGPPeeringPolicy` with a `120s` graceful restart timer so control-plane restarts preserve active connections.
