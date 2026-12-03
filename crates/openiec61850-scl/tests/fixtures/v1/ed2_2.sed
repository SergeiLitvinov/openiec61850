<?xml version="1.0" encoding="UTF-8"?>
<!-- Original project-authored fixture; MIT OR Apache-2.0. Not an IEC code component. -->
<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="C" release="5">
  <Header id="openiec61850-authored-v1" uuid="123e4567-e89b-42d3-a456-426614174000"/>
  <IED name="TestIED"><AccessPoint name="AP1"><Server><Authentication/><LDevice inst="LD0">
    <LN0 lnClass="LLN0" inst="" lnType="ln0">
      <Private type="urn:openiec61850:test"><ext:note xmlns:ext="urn:openiec61850:test">Keep &amp; preserve</ext:note></Private>
      <DataSet name="events"><FCDA ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/></DataSet>
      <ReportControl name="report" datSet="events" confRev="1" buffered="false" indexed="true">
        <TrgOps dchg="true" gi="true"/><OptFields seqNum="true" reasonCode="true"/>
        <RptEnabled max="1"/>
      </ReportControl>
    </LN0>
  </LDevice></Server></AccessPoint></IED>
  <DataTypeTemplates>
    <LNodeType id="ln0" lnClass="LLN0"><DO name="Mod" type="sps"/></LNodeType>
    <DOType id="sps" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true"><Val>false</Val></DA></DOType>
  </DataTypeTemplates>
</SCL>
