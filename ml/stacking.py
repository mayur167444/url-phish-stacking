"""Stacking with domain-grouped out-of-fold predictions.

sklearn's StackingClassifier does not pass groups to its inner CV, so the
meta-features are built here. At inference it works the same way: each base
model gives P(phishing), and logistic regression combines the three numbers.
"""
import numpy as np
from sklearn.base import clone
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold


class GroupStacking:
    def __init__(self, estimators, cv=5, C=1.0, seed=42):
        self.estimators = estimators
        self.cv = cv
        self.C = C
        self.seed = seed

    def fit(self, X, y, groups):
        y = np.asarray(y)
        groups = np.asarray(groups)
        folds = list(StratifiedGroupKFold(self.cv, shuffle=True, random_state=self.seed)
                     .split(X, y, groups))
        oof = np.zeros((len(y), len(self.estimators)))
        for train_idx, valid_idx in folds:
            for j, est in enumerate(self.estimators.values()):
                model = clone(est).fit(X.iloc[train_idx], y[train_idx])
                oof[valid_idx, j] = model.predict_proba(X.iloc[valid_idx])[:, 1]

        # no class weights here, so the output stays close to a real probability
        self.meta_ = LogisticRegression(C=self.C, max_iter=1000).fit(oof, y)
        self.base_models_ = {name: clone(est).fit(X, y) for name, est in self.estimators.items()}
        return self

    def base_proba(self, X):
        return {name: m.predict_proba(X)[:, 1] for name, m in self.base_models_.items()}

    def combine(self, base):
        return self.meta_.predict_proba(np.column_stack(list(base.values())))[:, 1]

    def predict_proba(self, X):
        p = self.combine(self.base_proba(X))
        return np.column_stack([1 - p, p])

    def meta_weights(self):
        coef = self.meta_.coef_[0]
        total = np.abs(coef).sum() or 1.0
        return dict(zip(self.base_models_, coef / total))
