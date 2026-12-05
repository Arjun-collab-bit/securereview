import random
import secrets


def make_reset_token():
    return secrets.token_urlsafe(32)


def shuffle_playlist(songs):
    random.shuffle(songs)
    return songs
