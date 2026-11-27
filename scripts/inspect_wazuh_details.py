import requests
from pathlib import Path

config = {}
for line in Path('.env').read_text().splitlines():
    line = line.strip()
    if line and not line.startswith('#') and '=' in line:
        key, value = line.split('=', 1)
        config[key] = value

api = requests.Session()
api.verify = config['WAZUH_SERVER_CA_BUNDLE']

indexer = requests.Session()
indexer.verify = config['WAZUH_INDEXER_CA_BUNDLE']
indexer.auth = (
    config['WAZUH_INDEXER_USER'],
    config['WAZUH_INDEXER_PASSWORD'],
)

response = api.post(
    config['WAZUH_SERVER_URL'] + '/security/user/authenticate',
    auth=(config['WAZUH_SERVER_USER'], config['WAZUH_SERVER_PASSWORD']),
    timeout=10,
)
response.raise_for_status()
api.headers.update({
    'Authorization': 'Bearer ' + response.json()['data']['token']
})

print('=== DETALLE DE CONTROLES SCA ===')
agents_response = api.get(
    config['WAZUH_SERVER_URL'] + '/agents',
    params={'limit': 100},
    timeout=15,
)
agents_response.raise_for_status()

for agent in agents_response.json().get('data', {}).get('affected_items', []):
    agent_id = agent.get('id')
    policies_response = api.get(
        config['WAZUH_SERVER_URL'] + '/sca/' + str(agent_id),
        timeout=15,
    )
    print('\nAgente:', agent_id, 'HTTP:', policies_response.status_code)

    if not policies_response.ok:
        continue

    policies = policies_response.json().get('data', {}).get('affected_items', [])
    for policy in policies:
        policy_id = policy.get('policy_id')
        print('Policy ID:', policy_id)
        print('Nombre:', policy.get('name'))
        print('Resumen:', {
            key: policy.get(key)
            for key in ('score', 'pass', 'fail', 'invalid', 'total_checks')
        })

        checks_response = api.get(
            config['WAZUH_SERVER_URL'] + '/sca/' + str(agent_id)
            + '/checks/' + str(policy_id),
            params={'limit': 2},
            timeout=20,
        )
        print('Checks HTTP:', checks_response.status_code)

        if checks_response.ok:
            checks_data = checks_response.json().get('data', {})
            checks = checks_data.get('affected_items', [])
            print('Total checks:', checks_data.get('total_affected_items'))
            if checks:
                print('Campos del check:', sorted(checks[0].keys()))
                print('Primer check:', {
                    key: checks[0].get(key)
                    for key in ('id', 'title', 'description', 'result', 'rationale', 'remediation')
                    if key in checks[0]
                })

print('\n=== DETALLE DE ALERTA ===')
response = indexer.post(
    config['WAZUH_INDEXER_URL'] + '/wazuh-alerts-*/_search',
    json={'size': 1, 'query': {'match_all': {}}},
    timeout=20,
)
print('HTTP:', response.status_code)
if response.ok:
    hits = response.json().get('hits', {}).get('hits', [])
    if hits:
        source = hits[0].get('_source', {})
        rule = source.get('rule') or {}
        data = source.get('data') or {}
        print('Campos rule:', sorted(rule.keys()))
        print('Campos data:', sorted(data.keys()))
        print('Rule ID:', rule.get('id'))
        print('Rule level:', rule.get('level'))
        print('Rule description:', rule.get('description'))

print('\n=== DETALLE DE VULNERABILIDAD ===')
response = indexer.post(
    config['WAZUH_INDEXER_URL'] + '/wazuh-states-vulnerabilities-*/_search',
    json={'size': 1, 'query': {'match_all': {}}},
    timeout=20,
)
print('HTTP:', response.status_code)
if response.ok:
    hits = response.json().get('hits', {}).get('hits', [])
    if hits:
        source = hits[0].get('_source', {})
        vulnerability = source.get('vulnerability') or {}
        score = vulnerability.get('score')
        print('Campos score:', sorted(score.keys()) if isinstance(score, dict) else type(score).__name__)
        if isinstance(score, dict):
            print('Valores score:', {
                key: score.get(key)
                for key in ('base', 'version', 'severity', 'vector')
                if key in score
            })
        print('Vulnerability ID:', vulnerability.get('id'))
        print('Severity:', vulnerability.get('severity'))
        print('Under evaluation:', vulnerability.get('under_evaluation'))
        print('Package:', (source.get('package') or {}).get('name'))
        print('Package version:', (source.get('package') or {}).get('version'))
