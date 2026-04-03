from abc import ABC, abstractmethod
from collections.abc import Iterator


class AIProvider(ABC):
    @abstractmethod
    def complete(self, system_prompt: str, user_prompt: str) -> str:
        pass

    def stream_complete(self, system_prompt: str, user_prompt: str) -> Iterator[str]:
        """Stream response tokens. Default: yields the entire response at once."""
        yield self.complete(system_prompt, user_prompt)
