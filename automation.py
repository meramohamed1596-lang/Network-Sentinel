class AutomationEngine:
    def __init__(self):
        self.mode = 'disabled'
        self.running = False
        self.history = []

    def enable_semi(self):
        self.mode = 'semi'
        self.history.append({'action': 'enable_semi'})

    def enable_full(self):
        self.mode = 'full'
        self.history.append({'action': 'enable_full'})

    def disable(self):
        self.mode = 'disabled'
        self.running = False
        self.history.append({'action': 'disable'})

    def start_run(self):
        if self.running:
            raise RuntimeError('run already in progress')
        self.running = True
        self.history.append({'action': 'start_run'})
        return True

    def stop(self):
        self.running = False
        self.history.append({'action': 'stop'})

    def is_high_risk(self, action):
        return action in ('delete', 'reload', 'shutdown_interface')
