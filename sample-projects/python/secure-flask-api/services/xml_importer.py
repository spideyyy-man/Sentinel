from lxml import etree

SAFE_XML_PARSER = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)


def parse_catalog_xml(raw_xml: bytes) -> dict:
    root = etree.fromstring(raw_xml, parser=SAFE_XML_PARSER)
    return {"root_tag": root.tag, "item_count": len(root)}
