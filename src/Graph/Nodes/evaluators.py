from sklearn.preprocessing import MultiLabelBinarizer
from sklearn.metrics import accuracy_score, precision_recall_fscore_support


def compute_individual_scores(y_true, y_pred, all_labels):
    return compute_grouped_scores([y_true], [y_pred], all_labels)


def compute_grouped_scores(all_y_true, all_y_pred, all_labels):
    """Exact label-set accuracy and multilabel micro and support-weighted metrics."""
    encoder = MultiLabelBinarizer(classes=all_labels)
    truth = encoder.fit_transform(all_y_true)
    predictions = encoder.transform(all_y_pred)
    scores = {"accuracy": float(accuracy_score(truth, predictions))}
    for average in ("micro", "weighted"):
        values = precision_recall_fscore_support(truth, predictions, average=average, zero_division=0)
        for name, value in zip(("precision", "recall", "f1"), values):
            scores[f"{name}_{average}"] = float(value)
            if average == "micro":
                scores[name] = float(value)  # Existing log consumers read these keys.
    return scores
