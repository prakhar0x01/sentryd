"""Bundled popularity lists for the ``name-distance`` (typosquat) evaluator.

A curated, offline set of widely-used package names per ecosystem. The list does
double duty:

* it is the set a candidate name is measured *against* (a hit must be near one of
  these), and
* membership marks a name as **known-legitimate**, so a popular package is never
  itself reported as a typosquat. This is the key tuning that keeps close-but-real
  pairs (e.g. ``preact`` vs ``react``) quiet — see the detector-authoring guide.

This is intentionally a high-signal subset, not an exhaustive top-N feed; the
a network-backed reputation feed can extend it later.
"""

from __future__ import annotations

from sentryd.core.models import Ecosystem

POPULAR_NPM: frozenset[str] = frozenset(
    {
        # frameworks / ui
        "react",
        "preact",
        "react-dom",
        "vue",
        "angular",
        "svelte",
        "next",
        "nuxt",
        "gatsby",
        # http / network
        "axios",
        "node-fetch",
        "got",
        "request",
        "superagent",
        "undici",
        "ws",
        # utilities
        "lodash",
        "underscore",
        "ramda",
        "left-pad",
        "moment",
        "dayjs",
        "date-fns",
        "uuid",
        "nanoid",
        "classnames",
        "immer",
        # cli / logging
        "chalk",
        "colors",
        "commander",
        "yargs",
        "inquirer",
        "ora",
        "debug",
        "winston",
        "pino",
        "signale",
        # build / tooling
        "webpack",
        "rollup",
        "vite",
        "esbuild",
        "babel",
        "typescript",
        "eslint",
        "prettier",
        "terser",
        "postcss",
        "tailwindcss",
        # test
        "jest",
        "mocha",
        "chai",
        "sinon",
        "vitest",
        "cypress",
        "playwright",
        # server / framework
        "express",
        "koa",
        "fastify",
        "hapi",
        "nest",
        "socket.io",
        "body-parser",
        "cors",
        "helmet",
        "morgan",
        # data / db
        "mongoose",
        "sequelize",
        "knex",
        "pg",
        "mysql",
        "mysql2",
        "redis",
        "ioredis",
        "prisma",
        # misc heavy hitters
        "dotenv",
        "rxjs",
        "graphql",
        "jsonwebtoken",
        "bcrypt",
        "passport",
        "semver",
        "glob",
        "rimraf",
        "fs-extra",
        "cross-env",
        "concurrently",
        "nodemon",
        "ts-node",
        "zod",
        "yup",
        "joi",
    }
)

POPULAR_PYPI: frozenset[str] = frozenset(
    {
        # http / network
        "requests",
        "urllib3",
        "httpx",
        "aiohttp",
        "certifi",
        "idna",
        "charset-normalizer",
        # data / science
        "numpy",
        "pandas",
        "scipy",
        "matplotlib",
        "scikit-learn",
        "seaborn",
        "pillow",
        # web frameworks
        "flask",
        "django",
        "fastapi",
        "starlette",
        "uvicorn",
        "gunicorn",
        "werkzeug",
        "jinja2",
        # core / packaging
        "setuptools",
        "pip",
        "wheel",
        "six",
        "packaging",
        "attrs",
        "typing-extensions",
        # config / data models
        "pydantic",
        "pyyaml",
        "click",
        "rich",
        "typer",
        "python-dotenv",
        # cloud / infra
        "boto3",
        "botocore",
        "google-cloud-storage",
        "azure-core",
        "kubernetes",
        "docker",
        # db / orm
        "sqlalchemy",
        "psycopg2",
        "pymongo",
        "redis",
        "alembic",
        # date / time
        "python-dateutil",
        "pytz",
        "arrow",
        # test / quality
        "pytest",
        "tox",
        "mypy",
        "ruff",
        "black",
        "flake8",
        "coverage",
        # security / crypto
        "cryptography",
        "pyjwt",
        "bcrypt",
        "paramiko",
        # misc
        "tqdm",
        "structlog",
        "loguru",
        "celery",
        "beautifulsoup4",
        "lxml",
        "openpyxl",
    }
)

POPULAR: dict[Ecosystem, frozenset[str]] = {
    Ecosystem.NPM: POPULAR_NPM,
    Ecosystem.PYPI: POPULAR_PYPI,
}
