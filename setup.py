"""Setuptools script for EndpointGalaxy / PathPlunderer."""

from pathlib import Path
from setuptools import find_packages, setup

ROOT = Path(__file__).resolve().parent

version_ns = {}
exec((ROOT / "endpointgalaxy" / "__version__.py").read_text(encoding="utf-8"), version_ns)

readme_text = (ROOT / "README.md").read_text(encoding="utf-8") if (ROOT / "README.md").is_file() else ""

setup(
    name="endpointgalaxy",
    version=version_ns["__version__"],
    description="Cross-platform subdomain and endpoint discovery tool for authorized security testing",
    long_description=readme_text,
    long_description_content_type="text/markdown",
    author="Victor Azariah",
    url="https://github.com/VictorAzariah/EndpointGalaxy",
    license="MIT",
    packages=find_packages(exclude=("tests", "tests.*")),
    include_package_data=True,
    zip_safe=False,
    python_requires=">=3.9",
    install_requires=[
        "httpx>=0.24.0",
        "tldextract>=3.4.0",
        "colorama>=0.4.6",
        "dnspython>=2.3.0",
        "requests>=2.28.0",
        "idna>=3.4",
    ],
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "build>=1.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "pathplunderer=endpointgalaxy.cli:main",
            "endpointgalaxy=endpointgalaxy.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Topic :: Security",
    ],
    keywords=[
        "subdomain-enumeration",
        "endpoint-discovery",
        "reconnaissance",
        "bug-bounty",
        "security",
        "pathplunderer",
    ],
)
