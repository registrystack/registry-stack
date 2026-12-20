"""Pinned conversion and SHACL evaluation for the pupil-school example."""

import json
import re
import sys


def offline(event, args):
    if event.startswith("socket.") or event == "urllib.Request":
        raise PermissionError


def iri(category, value):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
        raise ValueError
    return f"urn:example:{category}:{value}"


def expand(mapped, context):
    from rdflib import Graph
    from rdflib.plugins.parsers.jsonld import to_rdf

    # Construct the only allowed JSON-LD terms. Never interpret source keys as directives.
    if set(mapped) != {"pupils", "schools"}:
        raise ValueError
    nodes = []
    for pupil in mapped["pupils"]:
        if set(pupil) != {"id", "schoolId"}:
            raise ValueError
        nodes.append(
            {
                "@type": "Pupil",
                "id": iri("pupil", pupil["id"]),
                "schoolId": iri("school", pupil["schoolId"]),
            }
        )
    for school in mapped["schools"]:
        if set(school) != {"id", "kind"} or not isinstance(school["kind"], str):
            raise ValueError
        nodes.append(
            {
                "@type": "School",
                "id": iri("school", school["id"]),
                "kind": school["kind"],
            }
        )
    document = {"@context": context["@context"], "@graph": nodes}
    return to_rdf(document, Graph(), base="urn:example:batch", version=1.1)


def validate(mapped, source, context, shapes):
    from importlib.metadata import version

    if version("pyshacl") != "0.40.2" or version("rdflib") != "7.6.0":
        return "profile"

    from pyshacl.graph_abstraction import DataGraph
    from pyshacl.validator import Validator
    from rdflib import Graph, Namespace, URIRef

    try:
        data = DataGraph.from_rdflib(expand(mapped, context))
    except Exception:
        return "expansion"
    validator = Validator(data, shacl_graph=Graph().parse(data=shapes, format="turtle"))
    edu = Namespace("urn:example:education:")
    targets = {
        shape.node: shape
        for shape in validator.shacl_graph.shapes
        if not shape.is_property_shape
    }
    for shape_id, category in ((edu.PupilShape, "pupil"), (edu.SchoolShape, "school")):
        ids = source[category + "Ids"]
        if not isinstance(ids, list) or not ids:
            return "focus"
        expected = {URIRef(iri(category, value)) for value in ids}
        shape = targets.get(shape_id)
        if (
            len(expected) != len(ids)
            or len(expected) != len(mapped[category + "s"])
            or shape is None
            or shape.deactivated
            or shape.focus_nodes(data) != expected
        ):
            return "focus"
    conforms, _, _ = validator.run()
    return "ok" if conforms is True else "constraint"


if __name__ == "__main__":
    sys.addaudithook(offline)
    print(validate(*json.load(sys.stdin)))
