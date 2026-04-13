from abc import ABC, abstractmethod

from dockerpulse.models import ScanResult


class Scanner(ABC):
    """Port: scan a Docker image and return structured vulnerability data."""

    @abstractmethod
    def scan(self, image: str) -> ScanResult: ...
