"""The packaged legacy datasource maps to this install; custom content survives."""
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'frontend/scripts'))
from dashboard_binding import bind_packaged_prometheus


class DashboardBindingTests(unittest.TestCase):
    def test_only_packaged_datasource_references_change(self):
        model={'panels':[{'title':'packaged','datasource':{'type':'prometheus','uid':'k31-pool-prometheus'},'targets':[{'expr':'keep(k31-pool-prometheus)','datasource':{'type':'prometheus','uid':'k31-pool-prometheus'}}]},
                         {'title':'custom','datasource':{'type':'prometheus','uid':'custom'},'targets':[{'expr':'custom_query'}]},
                         {'title':'other plugin','datasource':{'type':'grafana','uid':'k31-pool-prometheus'}}],
               'templating':{'list':[{'datasource':'k31-pool-prometheus'}]}}
        original=copy.deepcopy(model)
        self.assertEqual(bind_packaged_prometheus(model,'actual-prometheus'),3)
        self.assertEqual(model['panels'][0]['datasource']['uid'],'actual-prometheus')
        self.assertEqual(model['panels'][0]['targets'][0]['expr'],original['panels'][0]['targets'][0]['expr'])
        self.assertEqual(model['panels'][1:],original['panels'][1:])
        self.assertEqual(bind_packaged_prometheus(model,'actual-prometheus'),0)

    def test_actual_packaged_template_resolves_every_legacy_prometheus_reference(self):
        path=Path(__file__).resolve().parents[1]/'frontend/config/dashboards/overview.json'
        model=json.loads(path.read_text(encoding='utf-8'))
        original_panels=len(model['panels'])
        self.assertGreater(bind_packaged_prometheus(model,'prometheus'),0)
        def refs(value):
            if isinstance(value,dict):
                if value.get('type')=='prometheus': yield value.get('uid')
                for child in value.values():yield from refs(child)
            elif isinstance(value,list):
                for child in value:yield from refs(child)
        self.assertNotIn('k31-pool-prometheus',list(refs(model)))
        self.assertEqual(len(model['panels']),original_panels)


if __name__=='__main__':unittest.main()
