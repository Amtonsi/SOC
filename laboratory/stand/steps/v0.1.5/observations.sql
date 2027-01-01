with alarms as (
 select distinct on(e.asset,e.kind) e.asset,e.kind,e.id,e.source,e.indexed,e.received,e.synthetic,e.quality,r.digest,r.transport,
 i.id as incident,i.rule,i.status,i.indexed case_indexed,i.occurrences,
 case when e.source='zabbix' then e.data->'problems'->0->>'description' end problem
 from incident i join evidence v on i.id=v.incident_id join event e on v.event_id=e.id join raw_event r on r.event_id=e.id
 where not e.synthetic and not i.synthetic and e.asset=i.asset and
 ((e.kind='zabbix.problem' and i.rule='availability' and e.data->'problems'->0->>'description' like '%restarted%') or
 (e.kind='agent.disconnected' and i.rule='agent-down'))
 order by e.asset,e.kind,e.received desc
)
select a.*,b.id as resumed,b.received as resumed_at,b.indexed as resumed_indexed,b.kind as resumed_kind
from alarms a join lateral (select e.id,e.received,e.indexed,e.kind from event e where e.asset=a.asset and e.source=a.source and e.received>a.received and not e.synthetic and e.kind=case a.source when 'zabbix' then 'zabbix.sample' else 'agent.active' end order by e.received limit 1) b on true order by asset
