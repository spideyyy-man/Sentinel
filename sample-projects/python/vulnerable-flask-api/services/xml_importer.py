from lxml import etree


def parse_catalog_xml(raw_xml: bytes) -> dict:
    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)
    root = etree.fromstring(raw_xml, parser=parser)
    return {"root_tag": root.tag, "item_count": len(root)}
