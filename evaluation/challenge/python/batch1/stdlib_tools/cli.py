import argparse
import os
import pickle
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("path")
    args = parser.parse_args()
    with open(args.path) as handle:
        print(handle.read())
    subprocess.run(["wc", "-l", args.path], check=True)


def load_bundled():
    here = os.path.dirname(__file__)
    with open(os.path.join(here, "defaults.pkl"), "rb") as handle:
        return pickle.load(handle)


if __name__ == "__main__":
    main()
