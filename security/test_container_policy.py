import unittest
from security.container_policy import check


class ContainerPolicyTests(unittest.TestCase):
    def test_literal_and_multistage(self):
        base = 'python:3.12-slim@sha256:' + 'a' * 64
        self.assertEqual(check(f'FROM {base} AS build\nFROM build AS runtime'), [base])

    def test_latest_missing_digest_and_arg_overrides_are_rejected(self):
        for source in ('FROM python', 'FROM python:latest', 'FROM python:3.12',
                       'FROM python:latest@sha256:' + 'a' * 64,
                       'ARG BASE=python:3.12@sha256:' + 'a' * 64 + '\nFROM ${BASE}',
                       'FROM python:3.12@sha256:' + 'a' * 64 + '\nFROM ubuntu:latest',
                       'FROM scratch'):
            with self.subTest(source=source), self.assertRaises(ValueError):
                check(source)
