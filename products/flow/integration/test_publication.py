# SPDX-License-Identifier: Apache-2.0
"""The publication selector changes the template, never the approved field set."""

import unittest

from projects import PERMIT_BUNDLE, publication_templates, read


class Templates(unittest.TestCase):
    def test_versions_and_projection_are_closed(self):
        templates = publication_templates()
        self.assertEqual([(name, v) for name, v, *_ in templates], [("permit", 1), ("permit-summary", 2)])
        self.assertNotEqual(templates[0][-1], templates[1][-1])
        self.assertEqual(read(PERMIT_BUNDLE / "document-generation.yaml")["project"]["id"], "permits")
        for _, _, schema, source in templates:
            self.assertFalse(schema["additionalProperties"])
            self.assertEqual(set(schema["required"]), {"permit", "capacity", "conditions"})
            self.assertEqual(set(schema["properties"]), set(schema["required"]))
            self.assertEqual(schema["properties"]["capacity"], dict(type="integer", minimum=0, maximum=10000))
            self.assertEqual(schema["properties"]["conditions"], dict(type="string", maxLength=200))
            self.assertNotIn("recipient", source)
            self.assertNotIn("contact", source)
