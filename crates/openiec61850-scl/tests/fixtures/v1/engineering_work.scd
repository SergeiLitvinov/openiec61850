<?xml version="1.0" encoding="UTF-8"?>
<!-- Original structural work/cancellation fixture; MIT OR Apache-2.0. No normative claim. -->
<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4">
  <Header id="authored-engineering-work"/>
  <Substation name="S"><VoltageLevel name="V"><Bay name="B"><LNode iedName="TestIED" ldInst="LD0" lnClass="LLN0" lnInst=""/></Bay></VoltageLevel></Substation>
  <Communication><SubNetwork name="lan" type="8-MMS">
    <ConnectedAP iedName="TestIED" apName="AP1"><Address><P type="IP">192.0.2.1</P></Address>
      <GSE ldInst="LD0" cbName="goose"><Address><P type="MAC-Address">01-0C-CD-01-00-01</P><P type="APPID">1001</P></Address></GSE>
      <SMV ldInst="LD0" cbName="sv"><Address><P type="MAC-Address"><![CDATA[01-0C-CD-04-00-01]]></P><P type="APPID">4001</P></Address></SMV>
    </ConnectedAP>
  </SubNetwork></Communication>
  <IED name="TestIED"><Services><DynAssociation/><ConfReportControl max="4"/></Services><AccessPoint name="AP1"><Server><Authentication/><LDevice inst="LD0">
    <LN0 lnClass="LLN0" inst="" lnType="ln0">
      <Private type="authored"><p:ExtRef xmlns:p="urn:private" iedName="foreign"/><ExtRef iedName="opaque"/></Private>
      <Inputs><ExtRef/><ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="MMS" srcCBName="report"/></Inputs>
      <DataSet name="events"><FCDA ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/></DataSet>
      <ReportControl name="report" datSet="events" confRev="1" buffered="false" indexed="true"><RptEnabled max="1"/></ReportControl>
      <GSEControl name="goose" datSet="events" confRev="1" type="GOOSE"/>
      <SampledValueControl name="sv" datSet="events" confRev="1" smvID="stream" multicast="true"/>
    </LN0>
  </LDevice></Server></AccessPoint></IED>
  <DataTypeTemplates>
    <LNodeType id="ln0" lnClass="LLN0"><DO name="Mod" type="sps"/></LNodeType>
    <DOType id="sps" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"><Val>false</Val></DA></DOType>
  </DataTypeTemplates>
</SCL>
