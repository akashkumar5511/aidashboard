# UCO Bank Procurement Tracker

Single-page HTML app served by nginx, packaged as a Docker image and deployed on Kubernetes.

```
.
├── src/index.html                      # the app
├── nginx.conf                          # nginx server config (port 8080, /healthz)
├── Dockerfile
├── k8s/                                # namespace, deployment, service, ingress
└── .github/workflows/docker-publish.yml  # builds and pushes image to GHCR
```

## Run locally
```bash
docker build -t procurement-tracker .
docker run --rm -p 8080:8080 procurement-tracker
# open http://localhost:8080
```

## Push to GitHub
```bash
git push origin main
```
GitHub Actions builds and publishes `ghcr.io/akashkumar5511/procurement-tracker:latest`.
The workflow publishes an image; it does not deploy to a cluster.

## Deploy to Kubernetes
The default Kustomize configuration intentionally has no public Ingress. Configure
a production hostname and TLS before adding `ingress.yaml` to `k8s/kustomization.yaml`.
If the GHCR package is private, configure an `imagePullSecret` in the Deployment.
Apply the internal Service and Deployment:
```bash
kubectl apply -k k8s/
kubectl -n procurement-tracker get pods
```
Quick test without ingress:
```bash
kubectl -n procurement-tracker port-forward svc/procurement-tracker 8080:80
```

## Update
Push to `main` -> new image -> `kubectl -n procurement-tracker rollout restart deploy/procurement-tracker`.

## Production limitation
This repository currently contains a static frontend with demo data. It has no
application backend, authentication, or Oracle persistence; do not use it for
production procurement records until those components are implemented and tested.
