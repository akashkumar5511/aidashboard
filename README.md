# UCO Bank Procurement Tracker

Single-page HTML app served by nginx, packaged as a Docker image and deployed on Kubernetes.

```
.
├── src/index.html                      # the app
├── nginx.conf                          # nginx server config (port 8080, /healthz)
├── Dockerfile
├── k8s/                                # namespace, deployment, service, ingress
└── .github/workflows/docker-publish.yml  # builds &amp; pushes image to GHCR
```

## Run locally
```bash
docker build -t procurement-tracker .
docker run --rm -p 8080:8080 procurement-tracker
# open http://localhost:8080
```

## Push to GitHub
```bash
git init
git add .
git commit -m "Procurement tracker: nginx + k8s"
git branch -M main
git remote add origin https://github.com/&lt;OWNER&gt;/procurement-tracker.git
git push -u origin main
```
GitHub Actions builds and publishes `ghcr.io/&lt;owner&gt;/procurement-tracker:latest`.
(If the package is private, create an `imagePullSecret` named `ghcr-secret` and uncomment it in `k8s/deployment.yaml`.)

## Deploy to Kubernetes
1. In `k8s/deployment.yaml` replace `OWNER` with your lowercase GitHub username/org.
2. In `k8s/ingress.yaml` set your real host (or delete the Ingress and use port-forward).
3. Apply:
```bash
kubectl apply -k k8s/
kubectl -n procurement-tracker get pods
```
Quick test without ingress:
```bash
kubectl -n procurement-tracker port-forward svc/procurement-tracker 8080:80
```

## Update
Push to `main` -&gt; new image -&gt; `kubectl -n procurement-tracker rollout restart deploy/procurement-tracker`.
