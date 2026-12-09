import unittest

from tests.test_codecheck import ids, run

BAD_COMPOSE = """services:
  db:
    image: postgres:latest
    privileged: true
    network_mode: host
    ports:
      - "5432:5432"
    environment:
      POSTGRES_PASSWORD: hunter2Hunter2
      DEBUG: "true"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"""

GOOD_COMPOSE = """services:
  db:
    image: postgres:16.4
    ports:
      - "127.0.0.1:5432:5432"
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set it}
      POSTGRES_DB: app
"""

BAD_WORKFLOW = """name: ci
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: someone/deploy-action@v1
      - run: echo "${{ github.event.pull_request.title }}"
      - name: leak
        run: |
          echo ${{ secrets.TOKEN }}
"""

GOOD_WORKFLOW = """name: ci
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: someone/deploy-action@0123456789abcdef0123456789abcdef01234567
      - name: greet
        env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
"""

BAD_K8S = """apiVersion: v1
kind: Pod
metadata:
  name: x
spec:
  hostNetwork: true
  containers:
    - name: c
      image: nginx
      securityContext:
        privileged: true
        runAsUser: 0
        allowPrivilegeEscalation: true
"""

K8S_SECRET = """apiVersion: v1
kind: Secret
metadata:
  name: s
data:
  password: aHVudGVyMg==
"""


class YamlRules(unittest.TestCase):
    def test_bad_compose(self):
        got = ids({"docker-compose.yml": BAD_COMPOSE})
        self.assertTrue({"YML001", "YML002", "YML003", "YML004", "YML005", "YML006", "YML007"} <= got, got)

    def test_good_compose_is_clean(self):
        self.assertFalse({i for i in ids({"docker-compose.yml": GOOD_COMPOSE}) if i.startswith("YML")})

    def test_bad_workflow(self):
        got = ids({".github/workflows/ci.yml": BAD_WORKFLOW})
        self.assertTrue({"YML020", "YML021", "YML022", "YML024", "YML025"} <= got, got)

    def test_good_workflow_is_clean(self):
        self.assertFalse({i for i in ids({".github/workflows/ci.yml": GOOD_WORKFLOW}) if i.startswith("YML")})

    def test_injection_only_flagged_inside_run(self):
        got = ids({".github/workflows/ci.yml": GOOD_WORKFLOW})
        self.assertNotIn("YML022", got)  # the interpolation is in env:, not run:

    def test_k8s(self):
        got = ids({"pod.yaml": BAD_K8S})
        self.assertTrue({"YML001", "YML004", "YML006", "YML011"} <= got, got)
        self.assertIn("YML013", ids({"secret.yaml": K8S_SECRET}))

    def test_compose_list_style_env_secret(self):
        yml = "services:\n  a:\n    image: x:1\n    environment:\n      - DB_PASSWORD=Sup3rS3cret!x\n"
        self.assertIn("YML005", ids({"compose.yaml": yml}))

    def test_tabs_and_placeholders(self):
        self.assertIn("YML008", ids({"a.yml": "a:\n\tb: 1\n"}))
        self.assertNotIn("YML005", ids({"a.yml": "password: your-password-here\ntoken: ${TOKEN}\n"}))

    def test_secret_value_not_echoed_in_snippet(self):
        for f in run({"docker-compose.yml": BAD_COMPOSE}):
            if f.rule_id == "YML005":
                self.assertEqual(f.snippet, "")
                self.assertGreater(f.line, 0)

    def test_suppression_comment(self):
        yml = "services:\n  a:\n    image: x:1\n    privileged: true  # codecheck: ignore[YML001]\n"
        self.assertNotIn("YML001", ids({"docker-compose.yml": yml}))

    def test_plain_yaml_not_over_flagged(self):
        got = ids({"config.yml": "name: demo\nretries: 3\nimage: logo.png\n"})
        self.assertFalse({i for i in got if i.startswith("YML")})


if __name__ == "__main__":
    unittest.main()
