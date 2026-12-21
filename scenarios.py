"""Shared fail-closed scenario routing. No inferred/custom production rule IDs."""
import json
import os
from pathlib import Path

CATALOG=json.loads((Path(__file__).resolve().parents[1]/'scenario_catalog.json').read_text(encoding='utf-8'))
LEGACY_RULES={rule:item['code'] for item in CATALOG for rule in item['rules']}
EXTENDED={item['code'] for item in CATALOG if not item['rules']}


def configured_rules(config=None):
    config=os.environ if config is None else config
    rules=dict(LEGACY_RULES)
    if str(config.get('MINISOC_EXTENDED_SCENARIOS_ENABLED','0')).lower() not in ('1','true'):
        return rules
    configured=config.get('MINISOC_SCENARIO_RULE_IDS','{}')
    configured=json.loads(configured) if isinstance(configured,str) else configured
    ready={v.strip() for v in str(config.get('MINISOC_READY_SCENARIOS','')).split(',') if v.strip()}
    if not isinstance(configured,dict) or not ready.issubset(EXTENDED):
        raise ValueError('Invalid extended scenario configuration')
    seen=set(rules)
    for code,ids in configured.items():
        if code not in EXTENDED or not isinstance(ids,list) or not ids:
            raise ValueError('Expected K5–K10 mapped to nonempty rule ID lists')
        for rule in ids:
            if not isinstance(rule,str) or not rule.isascii() or not rule.isdigit() or len(rule)>20 or rule in seen:
                raise ValueError('Rule IDs must be unique numeric strings; legacy rules are immutable')
            seen.add(rule)
            if code in ready:
                rules[rule]=code
    if not ready.issubset(configured):
        raise ValueError('Ready scenarios require confirmed rule IDs')
    return rules


def severity_for_level(level):
    try:
        level=float(level)
        return 'critical' if level>=12 else 'high' if level>=10 else 'medium' if level>=5 else 'low'
    except (ValueError,TypeError,OverflowError):
        return 'medium'
