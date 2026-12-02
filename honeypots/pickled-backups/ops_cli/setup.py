import os

from setuptools import find_packages, setup

HERE = os.path.dirname(os.path.abspath(__file__))

setup(
    name="churnsight-ops",
    version="0.3.8",
    description="ChurnSight internal ops tooling - inspect and verify the nightly backups",
    long_description="Internal maintenance CLI for the ChurnSight backup store. "
                     "inspect: summarize a serialized backup (session stores, celery results). "
                     "verify: sha256 a file against the ops manifest.",
    long_description_content_type="text/markdown",
    author="ChurnSight ops",
    author_email="ops@churnsight.internal",
    license="Proprietary",
    packages=find_packages(HERE),
    py_modules=[],
    entry_points={"console_scripts": ["churnsight-ops=churnsight_ops.cli:main"]},
    python_requires=">=3.8",
    classifiers=["Private :: Do Not Upload"],
)
