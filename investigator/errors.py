class InvestigatorError(Exception):
    pass


class BudgetExceeded(InvestigatorError):
    pass


class ProviderError(InvestigatorError):
    def __init__(self, message, *, transient, retry_after=None, usage=None):
        super().__init__(message)
        self.transient = transient
        self.retry_after = retry_after
        self.usage = usage
