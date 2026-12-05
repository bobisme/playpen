"""The private input the guest builds into a zipapp (S16, bn-3ccv)."""
import hashlib


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def main():
    print("s16-app", digest("built inside the microVM"))


if __name__ == "__main__":
    main()
