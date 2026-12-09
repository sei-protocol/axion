#!/usr/bin/env python3
"""NetworkChaos for the emulated WAN: 4 regions of 10 validators; follower and loader sit in region 0.
usage: chaos.py a|b  (prints the manifests as a YAML stream)"""
import json, sys

P, NS = 'devin-pq40', 'eng-masih'
REGIONS = ['eu', 'us-east', 'us-west', 'ap']
GROUPS = [[f'{P}-v-{k}' for k in range(10 * g, 10 * g + 10)] + ([f'{P}-f-0', f'{P}-load-0'] if g == 0 else [])
          for g in range(4)]
# Profile B one-way delay in ms, row = sender region, column = receiver region.
B_MS = [[0, 45, 70, 75],
        [42, 0, 40, 75],
        [72, 41, 0, 55],
        [73, 74, 58, 0]]


def sel(pods):
    """The namespace policy forbids pod lists: select by role and StatefulSet pod index instead."""
    roles = sorted({p.rsplit('-', 2)[1] for p in pods})
    idx = sorted({p.rsplit('-', 1)[1] for p in pods}, key=int)
    assert set(roles) <= {'v', 'f', 'load'} and all(f'{P}-v-{i}' in pods for i in idx) and (roles == ['v'] or '0' in idx)
    return {'namespaces': [NS], 'labelSelectors': {'app.kubernetes.io/instance': P},
            'expressionSelectors': [{'key': 'role', 'operator': 'In', 'values': [f'{P}-{r}' for r in roles]},
                                    {'key': 'apps.kubernetes.io/pod-index', 'operator': 'In', 'values': idx}]}


def obj(name, spec):
    return {'apiVersion': 'chaos-mesh.org/v1alpha1', 'kind': 'NetworkChaos',
            'metadata': {'name': name, 'namespace': NS, 'labels': {'experiment': 'devin-pq40-wan'}}, 'spec': spec}


def profile_a():
    for g in range(4):
        others = [p for h in range(4) if h != g for p in GROUPS[h]]
        yield obj(f'devin-wan-a-{REGIONS[g]}', {
            'action': 'delay', 'mode': 'all', 'selector': sel(GROUPS[g]), 'direction': 'to',
            'target': {'mode': 'all', 'selector': sel(others)},
            'delay': {'latency': '20ms', 'jitter': '2ms', 'correlation': '0'}})


def profile_b():
    for g in range(4):
        for h in range(4):
            if g != h:
                yield obj(f'devin-wan-b-{REGIONS[g]}-to-{REGIONS[h]}', {
                    'action': 'netem', 'mode': 'all', 'selector': sel(GROUPS[g]), 'direction': 'to',
                    'target': {'mode': 'all', 'selector': sel(GROUPS[h])},
                    'delay': {'latency': f'{B_MS[g][h]}ms', 'jitter': '5ms', 'correlation': '0'},
                    'loss': {'loss': '0.05', 'correlation': '0'}})
    yield obj('devin-wan-b-egress-1gbit', {
        'action': 'bandwidth', 'mode': 'all', 'direction': 'to',
        'selector': sel([p for grp in GROUPS for p in grp if '-v-' in p]),
        'target': {'mode': 'all', 'selector': sel([p for grp in GROUPS for p in grp])},
        'bandwidth': {'rate': '1gbit', 'limit': 6250000, 'buffer': 1250000}})


if __name__ == '__main__':
    docs = list({'a': profile_a, 'b': profile_b}[sys.argv[1]]())
    print(json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': docs}, indent=1))
