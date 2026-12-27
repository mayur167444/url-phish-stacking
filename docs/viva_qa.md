# Viva notes

Short answers in my own terms. Check each one against the code before the viva.

**1. What does your project do?**
It scores a URL as Authentic, Suspicious or Phishing from the URL text and
optionally DNS records, without opening the page.

**2. Why not a blacklist?**
A blacklist only knows what was already reported. A new domain is not on it.

**3. Bagging, boosting and stacking, what is the difference?**
Bagging trains many trees on resampled data and averages them, which lowers
variance. Boosting adds trees one after another to fix earlier errors. Stacking
trains a second model to combine the outputs of different first-level models.

**4. Why these three base models?**
Random Forest is bagging. XGBoost and LightGBM are boosting with different tree
growth, level-wise and leaf-wise by default. They are still all trees, so their
errors are correlated and I do not expect a huge gain.

**5. Why logistic regression as meta-learner?**
It only has three inputs, so a simple model is enough and unlikely to overfit. Its
coefficients show how much each base model counts, and its output is a usable
probability.

**6. Why out-of-fold predictions?**
If the meta-learner saw predictions on rows the base models trained on, they would
look too confident and it would learn the wrong weights.

**7. Why not sklearn's StackingClassifier?**
It does not pass groups to its inner cross-validation, so the same domain could be
on both sides of a fold. I wrote the loop. Prediction works the same way: three
probabilities into logistic regression.

**8. Why split by registrable domain?**
So the model does not memorise paths from the same site. `a.example.com/1` and
`b.example.com/2` always go to the same side.

**9. What is the NXDOMAIN leak?**
Old phishing sites are taken down, popular benign sites are not. A model can then
predict "phishing" whenever DNS fails. It scores well on old data and fails on a
live phishing page, which resolves fine.

**10. How do you handle it?**
Two modes. URL-only never sees DNS. For URL plus DNS I train on rows that resolve,
and the ablation compares both on the same rows.

**11. What is SSRF and how do you avoid it?**
Making a server request an address the attacker chooses, such as an internal
service. My backend makes no HTTP request to submitted URLs, and it blocks DNS
lookups for localhost, private and link-local hosts.

**12. How is TreeSHAP used, and why is it an approximation?**
I run it on each tree model, scale each result to the same total, and weight by
the meta-learner coefficients. The stack applies a sigmoid on top and the models
explain in different units, so this is not the exact SHAP value of the ensemble.
If the shap package fails, the UI says it is showing z-score deviations.

**13. What is the Brier score?**
Mean squared difference between predicted probability and the 0 or 1 label. Lower
is better. It tells me whether 0.8 behaves like 80%. The calibration curve shows
the same thing by bins.

**14. Which metrics matter most here?**
Recall, because a missed phishing page costs a password. False positive rate,
because people stop using a tool that blocks real sites. PR-AUC when classes are
imbalanced. Accuracy alone can hide both.

**15. How did you choose thresholds?**
On the validation split, never on test. The upper one maximises F1 with FPR at
most 2%. The lower one keeps about 97% recall. Between them is Suspicious.

**16. What about URL shorteners?**
The real destination is hidden. I flag known shorteners but do not follow them,
because following means making requests to unknown servers.

**17. What about a hacked genuine site?**
This is the biggest weakness. A compromised WordPress site has an old, normal
domain with proper DNS. Unless the path looks odd it will pass. Detecting it needs
page content or reputation data.

**18. Why not deep learning?**
The target is an 8GB laptop with no GPU. Tree ensembles train in minutes on
tabular features, and SHAP on trees is fast. A character-level network could find
patterns I did not hand-code, which is a fair thing to try later.

**19. Is your model reliable in the real world?**
Only as far as the test data matches real traffic. Dataset collection habits leak
into features, and phishing changes over time. I would test on a feed collected
after training before claiming anything.
