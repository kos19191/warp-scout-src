#!/usr/bin/env python3
"""Regression checks for the actual 52.6 strict-split UI and wiring."""
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(sys.argv.pop(1) if len(sys.argv) > 1 else '.')
A = '{http://schemas.android.com/apk/res/android}'

class StrictUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layout = ET.parse(ROOT / 'app/src/main/res/layout/activity_main.xml').getroot()
        cls.parent = {c: p for p in cls.layout.iter() for c in p}
        cls.activity = (ROOT / 'app/src/main/kotlin/dev/warpscout/app/MainActivity.kt').read_text()
        cls.prefs = (ROOT / 'app/src/main/kotlin/dev/warpscout/app/Prefs.kt').read_text()
        cls.gradle = (ROOT / 'app/build.gradle.kts').read_text()

    def by_tag(self, tag):
        matches = [e for e in self.layout.iter() if e.get(A + 'tag') == tag]
        self.assertEqual(len(matches), 1, tag)
        return matches[0]

    def test_controls_in_automation_not_hidden_legacy(self):
        for tag in ('switchStrictSeparation', 'applyStrictSeparation'):
            el = self.by_tag(tag)
            ancestors = []
            while el in self.parent:
                el = self.parent[el]
                ancestors.append(el)
            self.assertTrue(any(x.get(A+'id') == '@+id/groupAutoBody' for x in ancestors), tag)
            self.assertFalse(any(x.get(A+'tag') == 'legacyRoutesSection' for x in ancestors), tag)
            self.assertTrue(any(x.get(A+'id') == '@+id/pageBypass' for x in ancestors), tag)
            before_page = ancestors[:next(i for i, x in enumerate(ancestors) if x.get(A+'id') == '@+id/pageBypass')]
            self.assertFalse(any(x.get(A+'visibility') == 'gone' for x in before_page), tag)

    def test_setting_and_apply_are_wired(self):
        self.assertIn('strictSwitch.isChecked = prefs.featStrictSeparation', self.activity)
        self.assertIn('prefs.featStrictSeparation = isChecked', self.activity)
        self.assertIn('button.setOnClickListener { applyWithRoutes(getString(R.string.dirty_strict_separation)) }', self.activity)
        self.assertIn('strictSwitch.isEnabled = android.os.Build.VERSION.SDK_INT >= 29', self.activity)
        self.assertIn('button.isEnabled = android.os.Build.VERSION.SDK_INT >= 29', self.activity)
        self.assertIn('strictSeparation = featStrictSeparation', self.prefs)
        self.assertIn('ServiceSettingsStore.syncFromPrefs(this)', self.activity)
        self.assertNotIn('binding.panelApps.findViewWithTag<com.google.android.material.materialswitch.MaterialSwitch>(\n            "switchStrictSeparation"', self.activity)

    def test_version_and_translations(self):
        self.assertIn('versionCode = 292', self.gradle)
        self.assertIn('versionName = "1.10.52.6"', self.gradle)
        for lang in ('values', 'values-en'):
            root = ET.parse(ROOT / f'app/src/main/res/{lang}/strings.xml').getroot()
            names = {e.get('name') for e in root.findall('string')}
            self.assertIn('strict_separation_apply', names)
            self.assertIn('strict_separation_note', names)

if __name__ == '__main__':
    unittest.main()
