package k8srequiredlabels

test_missing_label_is_a_violation {
  results := violation with input as {"review": review({}), "parameters": {"labels": [{"key": "owner"}]}}
  count(results) == 1
}

test_label_of_the_wrong_shape_is_a_violation {
  results := violation with input as {"review": review({"owner": "X"}), "parameters": {"labels": [{"key": "owner", "allowedRegex": "^[a-z]+$"}]}}
  count(results) == 1
}

test_labelled_is_allowed {
  results := violation with input as {"review": review({"owner": "me"}), "parameters": {"labels": [{"key": "owner", "allowedRegex": "^[a-z]+$"}]}}
  count(results) == 0
}

review(labels) = {"object": {"metadata": {"name": "nginx", "labels": labels}}}
