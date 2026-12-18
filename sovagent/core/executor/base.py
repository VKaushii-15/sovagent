"""Common executor interface."""


class ExecutorError(RuntimeError):
    """The model could not be reached or gave no usable answer."""


class ModelExecutor:
    """
    Attributes:
        name: Short provider name
        model: Model identifier, checked by model_not_authorized
        region: Where the model runs, checked by out_of_jurisdiction
            ("LOCAL" for a model on our own machines)
    """

    name: str = "base"
    model: str = ""
    region: str = ""

    def available(self) -> bool:
        return True

    def generate(self, prompt: str) -> str:
        raise NotImplementedError
