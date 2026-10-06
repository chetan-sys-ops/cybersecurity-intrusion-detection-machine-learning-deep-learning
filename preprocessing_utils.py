"""Named preprocessing functions so saved model bundles load in the dashboard."""
import numpy as np


def signed_log(values):
    return np.sign(values) * np.log1p(np.abs(values))
