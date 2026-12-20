#!/usr/bin/env bash
set -euo pipefail
export REGISTRY_STACK_POSTURE=development

catalog_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
scratch_parent=${TMPDIR:-/tmp}
scratch_parent=${scratch_parent%/}
work_root=$(mktemp -d "$scratch_parent/registry-evidence-source-recipes.XXXXXX")
evidence_tool=("${EVIDENCECTL_BIN:-evidencectl}")

cleanup() {
	case "$work_root" in
	"$scratch_parent"/registry-evidence-source-recipes.*)
		rm -R -- "$work_root"
		;;
	*)
		printf 'Refusing to remove unexpected fixture workspace: %s\n' "$work_root" >&2
		return 1
		;;
	esac
}
trap cleanup EXIT

if ! command -v "${evidence_tool[0]}" >/dev/null 2>&1; then
	if [[ -z "${EVIDENCECTL_BIN:-}" ]] && command -v rstack >/dev/null 2>&1; then
		evidence_tool=(rstack evidence)
	else
		printf 'Install the Evidence component for rstack or set EVIDENCECTL_BIN to a matching evidencectl executable.\n' >&2
		exit 1
	fi
fi

recipes=(dhis2-tracker opencrvs-event-search dhis2-tracker-linked opencrvs-event-repeat)
destination=
if [[ $# -gt 0 ]]; then
	if [[ $# -ne 3 || "$1" != --prepare || -z "$3" ]]; then
		printf 'Usage: bash run-fixtures.sh [--prepare RECIPE NEW_DIRECTORY]\n' >&2
		exit 1
	fi
	for recipe in "${recipes[@]}"; do
		if [[ "$2" == "$recipe" ]]; then
			recipes=("$recipe")
			destination=$3
			break
		fi
	done
	if [[ -z "$destination" || -e "$destination" || -L "$destination" ]]; then
		printf 'Choose a recipe listed in README.md and a project directory that does not exist yet.\n' >&2
		exit 1
	fi
fi

for recipe_name in "${recipes[@]}"; do
	recipe_dir="$catalog_dir/$recipe_name"
	project_dir="$work_root/$recipe_name"
	seed_file="$recipe_dir/fixture-validation/evidence.yaml"
	definition_file="$recipe_dir/fixture-validation/assertion-definitions.yaml"

	marker_count=$(awk '/^# SOURCE_RECIPE_ASSERTION_DEFINITIONS$/ { count += 1 } END { print count + 0 }' "$seed_file")
	if [[ "$marker_count" -ne 1 ]]; then
		printf 'Recipe %s requires exactly one assertion-definition insertion marker, found %s.\n' "$recipe_name" "$marker_count" >&2
		exit 1
	fi
	if [[ ! -f "$definition_file" ]] || ! awk 'NF && $0 !~ /^[[:space:]]*#/ { found = 1 } END { exit(found ? 0 : 1) }' "$definition_file"; then
		printf 'Recipe %s requires a non-empty synthetic assertion-definition fragment.\n' "$recipe_name" >&2
		exit 1
	fi

	cp -R "$recipe_dir/fixture-validation" "$project_dir"
	"${evidence_tool[@]}" source import --export "$recipe_dir" "$project_dir" >/dev/null
	assertion_map_count=$(awk '/^assertionDefinitions:$/ { count += 1 } END { print count + 0 }' "$project_dir/evidence.yaml")
	if [[ "$assertion_map_count" -ne 1 ]]; then
		printf 'Imported recipe %s requires exactly one assertionDefinitions map, found %s.\n' "$recipe_name" "$assertion_map_count" >&2
		exit 1
	fi

	awk -v definition_file="$project_dir/assertion-definitions.yaml" '
    /^assertionDefinitions:$/ {
      print
      while ((getline line < definition_file) > 0) print line
      close(definition_file)
      next
    }
    { print }
  ' "$project_dir/evidence.yaml" >"$project_dir/evidence.complete.yaml"
	mv "$project_dir/evidence.complete.yaml" "$project_dir/evidence.yaml"

	if [[ -n "$destination" ]]; then
		mkdir -m 700 -- "$destination"
		cp -R "$project_dir/." "$destination/"
		printf 'Prepared the synthetic project. Run evidencectl check and test with local-target.yaml before use.\n'
		exit 0
	fi

	"${evidence_tool[@]}" check "$project_dir" --target "$project_dir/local-target.yaml"
	"${evidence_tool[@]}" test "$project_dir" --target "$project_dir/local-target.yaml"
done

printf 'Evidence source recipe fixtures passed. No live provider was contacted.\n'
