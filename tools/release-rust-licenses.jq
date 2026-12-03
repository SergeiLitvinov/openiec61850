{
  target: $target,
  packages: ([
    .packages[]
    | select(.source != null)
    | {name, version, source, license}
  ] | sort_by(.name, .version, .source))
}
