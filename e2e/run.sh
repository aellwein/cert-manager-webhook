#!/usr/bin/env bash
# Issues certificates in a kind cluster with cert-manager and Pebble, through the Helm charts of
# the Go webhooks, unchanged but for the image, which is the test webhook of this library.
#
# Needs docker, kind, kubectl, helm and git. KIND names another kind binary, KEEP=1 keeps the
# cluster, ISSUE_TIMEOUT changes how long a certificate may take. The kubeconfig of the user is not
# touched.
set -euo pipefail

kind=${KIND:-kind}
cluster=cmw-e2e
node=kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
cert_manager=v1.22.0
# name, commit of the chart, API group
webhooks=(
  "desec 75cdba77d3059aefc2ef17a54aa08c2aeb1137cf com.desec.webhook"
  "netcup f0561c627dd7014b43f45959ead4b6a619b9ed00 com.netcup.webhook"
)

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
export KUBECONFIG="$work/kubeconfig"

if grep -qx "$cluster" <<<"$("$kind" get clusters 2>/dev/null)"; then
  echo "the cluster $cluster exists already; delete it first" >&2
  exit 1
fi

finish() {
  status=$?
  if [ "$status" -ne 0 ]; then
    kubectl get pods,certificates,orders,challenges -A || true
    kubectl -n cert-manager logs deployment/cert-manager --tail=40 || true
    for webhook in "${webhooks[@]}"; do
      read -r name _ <<<"$webhook"
      kubectl -n cert-manager logs "deployment/$name-cert-manager-webhook-$name" --tail=40 || true
    done
  fi
  if [ "${KEEP:-}" = 1 ]; then
    echo "kept the cluster $cluster, KUBECONFIG=$KUBECONFIG"
  else
    "$kind" delete cluster --name "$cluster" || true
    rm -rf "$work"
  fi
}
trap finish EXIT

docker build --quiet --file "$root/e2e/Dockerfile" --tag cmw-e2e:e2e "$root"
"$kind" create cluster --name "$cluster" --image "$node" --wait 120s
"$kind" load docker-image cmw-e2e:e2e --name "$cluster"

kubectl apply -f "$root/e2e/challtestsrv.yaml"
address=$(kubectl -n acme-test get service challtestsrv -o jsonpath='{.spec.clusterIP}')
sed "s/CHALLTESTSRV/$address/" "$root/e2e/acme.yaml" | kubectl apply -f -
kubectl -n acme-test rollout status deployment/challtestsrv --timeout=180s
kubectl -n acme-test rollout status deployment/zone --timeout=180s
kubectl -n acme-test rollout status deployment/pebble --timeout=180s
dns=$(kubectl -n acme-test get service zone -o jsonpath='{.spec.clusterIP}')

# cert-manager checks the records itself, at the DNS server of the test.
helm install cert-manager oci://quay.io/jetstack/charts/cert-manager --version "$cert_manager" \
  --namespace cert-manager --create-namespace --wait --timeout 5m --set crds.enabled=true \
  --set "extraArgs={--dns01-recursive-nameservers-only,--dns01-recursive-nameservers=$dns:53}"
kubectl -n cert-manager create secret generic e2e-dummy --from-literal=api-token=dummy

for webhook in "${webhooks[@]}"; do
  read -r name commit group <<<"$webhook"
  git init --quiet "$work/$name"
  git -C "$work/$name" fetch --quiet --depth 1 \
    "https://github.com/aellwein/cert-manager-webhook-$name" "$commit"
  git -C "$work/$name" checkout --quiet FETCH_HEAD

  helm install "$name" "$work/$name/charts/cert-manager-webhook-$name" --namespace cert-manager \
    --set image.repository=cmw-e2e --set image.tag=e2e --set image.pullPolicy=Never
  deployment="deployment/$name-cert-manager-webhook-$name"
  kubectl -n cert-manager rollout status "$deployment" --timeout=180s
  kubectl wait "apiservice/v1alpha1.$group" --for=condition=Available --timeout=120s

  kubectl apply -f - <<YAML
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: $name
spec:
  acme:
    server: https://pebble.acme-test.svc:14000/dir
    skipTLSVerify: true
    privateKeySecretRef:
      name: $name-account
    solvers:
      # The record is there once the webhook has answered. Without this, cert-manager checks it
      # and then waits 60 seconds for each challenge.
      - waitInsteadOfSelfCheck: 0s
        dns01:
          webhook:
            groupName: $group
            solverName: challtestsrv
            config:
              url: http://challtestsrv.acme-test.svc:8055
              secretName: e2e-dummy
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: $name
  namespace: default
spec:
  secretName: $name-tls
  dnsNames: ["$name.example.com", "*.$name.example.com"]
  issuerRef:
    kind: ClusterIssuer
    name: $name
YAML
  kubectl wait "certificate/$name" --for=condition=Ready --timeout="${ISSUE_TIMEOUT:-300s}"
  kubectl wait challenges --all -A --for=delete --timeout=120s

  logs=$(kubectl -n cert-manager logs "$deployment")
  for path in set-txt clear-txt; do
    count=$(grep -c "written.*path=\"$path\"" <<<"$logs" || true)
    if [ "$count" -lt 2 ]; then
      echo "$name: wanted two calls of $path, got $count" >&2
      exit 1
    fi
  done
  echo "$name: certificate issued and records cleaned up"
done

# Needs the discovery of every API group, so also of the webhooks.
kubectl create namespace discovery
kubectl delete namespace discovery --timeout=120s
echo "a namespace can be deleted"
