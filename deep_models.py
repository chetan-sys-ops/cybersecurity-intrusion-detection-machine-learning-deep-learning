"""Tabular neural baselines; feature order is not network-flow temporal order."""
import numpy as np
import copy
import torch
from torch import nn


class Network(nn.Module):
    def __init__(self, kind, dimensions, classes):
        super().__init__()
        self.kind = kind
        if kind == 'cnn':
            self.encoder = nn.Sequential(nn.Conv1d(1, 32, 3, padding=1), nn.ReLU())
            self.head = nn.Sequential(nn.Linear(32 * dimensions, 64), nn.ReLU(), nn.Linear(64, classes))
        else:
            recurrent = nn.LSTM if kind == 'lstm' else nn.GRU
            self.encoder = recurrent(1, 32, batch_first=True, bidirectional=True)
            self.head = nn.Sequential(nn.Linear(128, 64), nn.ReLU(), nn.Linear(64, classes))

    def forward(self, x):
        if self.kind == 'cnn':
            hidden = self.encoder(x.unsqueeze(1)).flatten(1)
        else:
            sequence = self.encoder(x.unsqueeze(-1))[0]
            hidden = torch.cat([sequence.mean(dim=1), sequence[:, -1]], dim=1)
        return self.head(hidden)


class TorchClassifier:
    def __init__(self, kind, dimensions, classes, seed, epochs=20, batch_size=256, patience=5):
        torch.set_num_threads(4)
        torch.manual_seed(seed)
        torch.use_deterministic_algorithms(True)
        self.network = Network(kind, dimensions, classes)
        self.epochs = epochs
        self.seed = seed
        self.batch_size = batch_size
        self.patience = patience
        self.kind = kind
        self.history = []

    def fit(self, x, y, validation=None):
        generator = torch.Generator().manual_seed(self.seed)
        dataset = torch.utils.data.TensorDataset(torch.tensor(x, dtype=torch.float32), torch.tensor(y, dtype=torch.long))
        loader = torch.utils.data.DataLoader(dataset, batch_size=self.batch_size, shuffle=True, generator=generator)
        counts = np.bincount(y)
        loss_fn = nn.CrossEntropyLoss(weight=torch.tensor(len(y) / (len(counts) * counts), dtype=torch.float32))
        optimizer = torch.optim.Adam(self.network.parameters(), lr=.001)
        self.network.train()
        best_loss, best_state, stale = float('inf'), None, 0
        if validation is not None:
            vx = torch.tensor(validation[0], dtype=torch.float32)
            vy = torch.tensor(validation[1], dtype=torch.long)
        for epoch in range(self.epochs):
            self.network.train()
            total = 0.
            for batch, target in loader:
                optimizer.zero_grad()
                loss = loss_fn(self.network(batch), target)
                loss.backward()
                nn.utils.clip_grad_norm_(self.network.parameters(), 5.)
                optimizer.step()
                total += float(loss.detach()) * len(batch)
            entry = {'epoch': epoch + 1, 'training_loss': total / len(y)}
            if validation is not None:
                self.network.eval()
                with torch.no_grad():
                    validation_loss = float(loss_fn(self.network(vx), vy))
                entry['validation_loss'] = validation_loss
                if validation_loss < best_loss - 1e-5:
                    best_loss = validation_loss
                    best_state = copy.deepcopy(self.network.state_dict())
                    self.best_epoch = epoch + 1
                    stale = 0
                else:
                    stale += 1
            self.history.append(entry)
            print(f'{self.kind} epoch {epoch + 1}/{self.epochs}: {entry}', flush=True)
            if validation is not None and stale >= self.patience:
                break
        if best_state is not None:
            self.network.load_state_dict(best_state)
        return self

    def predict_proba(self, x):
        self.network.eval()
        batches = []
        with torch.no_grad():
            for start in range(0, len(x), 512):
                batches.append(torch.softmax(self.network(torch.tensor(x[start:start + 512], dtype=torch.float32)), dim=1).numpy())
        if not batches:
            return np.empty((0, self.network.head[-1].out_features))
        return np.concatenate(batches)
