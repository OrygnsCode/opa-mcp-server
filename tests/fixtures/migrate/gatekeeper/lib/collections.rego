package lib.collections

# True when the array holds the element.
contains(arr, elem) {
    arr[_] == elem
}

missing(required, provided) = result {
    result := {x | x := required[_]; not contains(provided, x)}
}
