from abc import ABC, abstractmethod


class ImageBuilder(ABC):
    """Port: build an image from Dockerfile text and clean it up afterwards."""

    @abstractmethod
    def build(self, dockerfile: str, tag: str) -> None:
        """Build *dockerfile* as *tag*. Raise ``RuntimeError`` if the build fails."""

    @abstractmethod
    def remove(self, tag: str) -> None:
        """Delete the image *tag*. Best effort: never raises."""
