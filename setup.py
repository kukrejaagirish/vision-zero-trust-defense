from setuptools import setup, find_packages

setup(
    name="vision-zero-trust-defense",
    version="1.0.0",
    description="VISION - Enterprise Zero-Trust Microsegmentation & Lateral Movement Defense Engine",
    author="Mr. Girish Ramesh Kukreja",
    author_email="kukrejaagirish@gmail.com",
    packages=find_packages(),
    python_requires=">=3.10",
    entry_points={
        "console_scripts": [
            "vision=vision.cli:main",
        ],
    },
)
