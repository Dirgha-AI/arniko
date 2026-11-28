import tempfile


class Report:
    def prepare(self):
        self.path = tempfile.mktemp()
        return self.path
