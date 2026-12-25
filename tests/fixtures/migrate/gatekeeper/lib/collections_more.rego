package lib.collections

# In the file next to collections.rego, `contains` is still the function there
# and not the built-in for strings.
contains_all(arr, elems) {
    all([ok | e := elems[_]; ok := contains(arr, e)])
    count([e | e := elems[_]; not contains(arr, e)]) == 0
}
