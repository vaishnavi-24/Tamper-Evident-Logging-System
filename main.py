# file: main.py

import hashlib
import json
import time
from typing import List, Optional


class LogEntry:
    def __init__(self, timestamp: float, event: str, prev_hash: str):
        self.timestamp = timestamp
        self.event = event
        self.prev_hash = prev_hash
        self.hash = self.compute_hash()

    def compute_hash(self) -> str:
        data = f"{self.timestamp}-{self.event}-{self.prev_hash}"
        return hashlib.sha256(data.encode()).hexdigest()

    def to_dict(self):
        return {
            "timestamp": self.timestamp,
            "event": self.event,
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }

    @staticmethod
    def from_dict(data: dict):
        entry = LogEntry(
            timestamp=data["timestamp"],
            event=data["event"],
            prev_hash=data["prev_hash"],
        )
        entry.hash = data["hash"]  # preserve stored hash
        return entry


class TamperEvidentLog:
    def __init__(self):
        self.logs: List[LogEntry] = []

    def add_log(self, event: str):
        prev_hash = self.logs[-1].hash if self.logs else "0" * 64
        entry = LogEntry(time.time(), event, prev_hash)
        self.logs.append(entry)

    def verify_integrity(self) -> Optional[int]:
        for i, entry in enumerate(self.logs):
            expected_hash = entry.compute_hash()

            if entry.hash != expected_hash:
                return i  # tampered entry

            if i > 0 and entry.prev_hash != self.logs[i - 1].hash:
                return i  # broken chain

        return None  # no tampering

    def save_to_file(self, filename: str):
        with open(filename, "w") as f:
            json.dump([log.to_dict() for log in self.logs], f, indent=4)

    def load_from_file(self, filename: str):
        with open(filename, "r") as f:
            data = json.load(f)
            self.logs = [LogEntry.from_dict(entry) for entry in data]

    def print_logs(self):
        for i, log in enumerate(self.logs):
            print(f"[{i}] {time.ctime(log.timestamp)} | {log.event}")
            print(f"     Hash: {log.hash}")
            print(f"     Prev: {log.prev_hash}\n")


# -----------------------
# CLI INTERFACE
# -----------------------

def main():
    log_system = TamperEvidentLog()

    try:
        log_system.load_from_file("logs.json")
    except FileNotFoundError:
        pass

    while True:
        print("\n1. Add Log")
        print("2. Verify Logs")
        print("3. Show Logs")
        print("4. Exit")

        choice = input("Choose: ")

        if choice == "1":
            event = input("Enter event: ")
            log_system.add_log(event)
            log_system.save_to_file("logs.json")
            print("Log added.")

        elif choice == "2":
            result = log_system.verify_integrity()
            if result is None:
                print("Logs are valid. No tampering detected.")
            else:
                print(f"Tampering detected at log index: {result}")

        elif choice == "3":
            log_system.print_logs()

        elif choice == "4":
            break

        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()