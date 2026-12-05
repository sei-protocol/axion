#!/usr/bin/env bash
# Prints the manifests of a network of $1 validators, a follower and a load
# pod, each alone on its node. $2 is the validators' instance type.
n=$1 type=${2:-c7i.8xlarge} load_type=${3:-c7i.24xlarge}
# No network has more than 40 validators.
[ "$n" -le 40 ] || { echo "at most 40 validators, not $n" >&2; exit 1; }
# P prefixes every name, so that two networks can run side by side.
P=${P:-devin-pqt}
script=$(sed 's/^/    /' "$(dirname "$0")/node.sh")
pod_spec() { # instance type, cpu request, memory
cat <<Y
      terminationGracePeriodSeconds: 5
      nodeSelector:
        node.kubernetes.io/instance-type: $1
        sei.io/workload: sei-validator
      tolerations:
      - {effect: NoSchedule, key: sei.io/workload, value: sei-validator}
      affinity:
        podAntiAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
          - topologyKey: kubernetes.io/hostname
            labelSelector: {matchLabels: {app.kubernetes.io/instance: devin-pq-transport}}
      volumes:
      - {name: tmp, emptyDir: {}}
      - {name: script, configMap: {name: $P-node, defaultMode: 0755}}
Y
}
container() { # name, cpu, memory, command
cat <<Y
      - name: $1
        image: python:3.12-bookworm
        command: $4
        workingDir: /data
        resources: {requests: {cpu: "$2", memory: $3}, limits: {memory: $3}}
        volumeMounts:
        - {name: $P-data, mountPath: /data}
        - {name: tmp, mountPath: /tmp}
        - {name: script, mountPath: /script}
Y
}
claim() { # size
cat <<Y
  volumeClaimTemplates:
  - metadata: {name: $P-data, labels: {app.kubernetes.io/instance: devin-pq-transport}}
    spec:
      accessModes: [ReadWriteOnce]
      storageClassName: gp3
      volumeAttributesClassName: sei-gp3-performance-10k-1000-v1
      resources: {requests: {storage: $1}}
Y
}
sts() { # name, replicas, instance type, cpu, memory, disk, command
cat <<Y
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: $1, labels: {app.kubernetes.io/instance: devin-pq-transport}}
spec:
  serviceName: $P
  replicas: $2
  podManagementPolicy: Parallel
  persistentVolumeClaimRetentionPolicy: {whenDeleted: Delete, whenScaled: Delete}
  selector: {matchLabels: {app.kubernetes.io/instance: devin-pq-transport, role: $1}}
  template:
    metadata: {labels: {app.kubernetes.io/instance: devin-pq-transport, role: $1}}
    spec:
$(pod_spec "$3")
      containers:
$(container node "$4" "$5" "$7")
$(claim "$6")
Y
}
cat <<Y
apiVersion: v1
kind: ConfigMap
metadata: {name: $P-node, labels: {app.kubernetes.io/instance: devin-pq-transport}}
data:
  node.sh: |
$script
---
apiVersion: v1
kind: Service
metadata: {name: $P, labels: {app.kubernetes.io/instance: devin-pq-transport}}
spec:
  clusterIP: None
  publishNotReadyAddresses: true
  selector: {app.kubernetes.io/instance: devin-pq-transport}
  ports: [{name: p2p, port: 26000}, {name: rpc, port: 26001}, {name: metrics, port: 26002}, {name: ctl, port: 8000}]
Y
sts $P-v "$n" "$type" 28 48Gi 200Gi '["bash", "/script/node.sh"]'
# The follower is the StatefulSet whose only pod is named $P-f-0; the
# network names it so too.
sts $P-f 1 "$type" 28 48Gi 200Gi '["bash", "/script/node.sh"]'
sts $P-load 1 "$load_type" 90 160Gi 400Gi '["sleep", "infinity"]'
