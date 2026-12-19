# Quickstart Guide: nimbusctl Cluster Auth & Preview Environments

## CLI Authentication
Install `nimbusctl` and authenticate against your tenant organization SSO:

```bash
nimbusctl auth login --org nimbus-cloud
nimbusctl cluster use staging-us-west
```

## Preview Deployments
Pull requests automatically provision ephemeral namespaces (`pr-<id>.preview.nimbus.internal`) with automatic TTL cleanup after 24 hours. For developer support, ask in `#nimbus-devex`.
