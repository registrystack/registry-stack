# SPDX-License-Identifier: Apache-2.0
"""A custody status alone cannot prove erasure from the fixture's object store."""
import unittest
from file_retention import object_count, require_versions


class Retention(unittest.TestCase):
    def test_require_the_whole_object_listing(self):
        def listing(flag, keys, contents):
            return ('<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                    f'<IsTruncated>{flag}</IsTruncated><KeyCount>{keys}</KeyCount>'
                    + '<Contents><Key>object</Key></Contents>' * contents + '</ListBucketResult>')

        self.assertEqual(object_count(listing("false", 0, 0)), 0)
        self.assertEqual(object_count(listing("false", 4, 4)), 4)
        for incomplete in (listing("true", 0, 0), listing("false", 0, 1), '<Error/>'):
            with self.assertRaises(ValueError):
                object_count(incomplete)

    def test_missing_or_unexpected_retained_versions_fail(self):
        expected = {"obsolete": "erased", "latest": "ready"}
        require_versions(dict(expected), expected)
        for actual in (dict(latest="ready"), dict(expected, obsolete="erasure-pending"),
                       dict(expected, extra="erased")):
            with self.assertRaises(ValueError):
                require_versions(actual, expected)
