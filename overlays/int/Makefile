.PHONY: external-secrets tools

EXPERIMENT=int
SERVER_CHART_VERSION := 38.0.4
DAEMON_CHART_VERSION := 38.0.3
UI_CHART_VERSION := 38.0.1

helm:
	helm repo add rucio https://rucio.github.io/helm-charts
	helm repo update

rucio-server: helm
	helm template fnal rucio/rucio-server --version=${SERVER_CHART_VERSION} --values=rucio/values-rucio-server.yaml > rucio/helm-rucio-server.yaml

rucio-daemons: helm
	helm template fnal rucio/rucio-daemons --version=${DAEMON_CHART_VERSION} --values=rucio/values-rucio-daemons.yaml > rucio/helm-rucio-daemons.yaml

rucio-webui: helm
	helm template fnal rucio/rucio-webui --version=${UI_CHART_VERSION} --values=rucio/values-rucio-webui.yaml > rucio/helm-rucio-webui.yaml

external-secrets:
	helm template fnal ../../charts/rucio-fnal/charts/external-secrets --values=external-secrets/values-rucio.yaml > external-secrets/helm-rucio-es.yaml
	helm template fnal ../../charts/rucio-fnal/charts/external-secrets --values=external-secrets/values-shared.yaml > external-secrets/helm-shared-es.yaml

tools:
	helm template fnal ../../charts/rucio-fnal/charts/grid-cert-oci --values=tools/values.yaml > tools/helm-gridcerts.yaml

rucio: external-secrets rucio-server rucio-daemons rucio-webui

# get-secrets:
# 	mkdir -p rucio/etc/.secrets
# 	vault kv get --field=${EXPERIMENT}-server-hostkey secret/rucio/${EXPERIMENT}-rucio/rucio  > rucio/etc/.secrets/hostkey.pem
# 	vault kv get --field=${EXPERIMENT}-server-hostcert secret/rucio/${EXPERIMENT}-rucio/rucio  > rucio/etc/.secrets/hostcert.pem
# 	vault kv get --field=${EXPERIMENT}-server-cafile secret/rucio/${EXPERIMENT}-rucio/rucio  > rucio/etc/.secrets/ca.pem
# 	vault kv get --field=${EXPERIMENT}-db-conn-str secret/rucio/${EXPERIMENT}-rucio/rucio  > rucio/etc/.secrets/db-conn-str.txt
# 	curl https://raw.githubusercontent.com/rucio/rucio/master/etc/automatix.json > rucio/etc/.secrets/automatix.json

#clean-secrets:
#	rm -rf rucio/etc/.secrets

run-dump: 
	kubectl kustomize .

dump: get-secrets rucio run-dump clean-secrets

run-apply:  
	kubectl apply -k .

argocd-sync:
	mkdir -p build
	kustomize build . --enable-helm > build/build.yaml
	argocd app sync rucio-int-argo --local ./build

#apply: get-secrets rucio run-apply clean-secrets
apply: rucio run-apply
