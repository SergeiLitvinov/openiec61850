<?xml version="1.0" encoding="UTF-8"?>
<!-- Authored structural source-navigation fixture; MIT OR Apache-2.0, no normative claim. -->
<SCL xmlns="http://www.iec.ch/61850/2003/SCL" xmlns:v="urn:authored:vendor" version="2007" revision="B" release="4">
  <Header id="original-source-links"/>
  <Substation name="S"><VoltageLevel name="V"><Bay name="B">
    <LNode iedName="A" ldInst="LD1" lnClass="LLN0"/>
    <LNode iedName="None" lnClass="XCBR" lnInst="1"/>
    <Private type="authored"><LNode iedName="A" ldInst="LD1" lnClass="LLN0"/></Private>
    <v:LNode iedName="A" ldInst="LD1" lnClass="LLN0"/>
  </Bay></VoltageLevel></Substation>
  <IED name="A"><AccessPoint name="AP1"><Server>
    <LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="ln0">
      <DataSet name="events">
        <FCDA ldInst="LD1" lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/>
        <FCDA ldInst="absent" lnClass="LLN0" doName="Mod" fc="ST"/>
        <FCDA lnClass="LLN0" doName="Mod" daName="stVal" fc="ST" ix="0"/>
      </DataSet>
    </LN0></LDevice>
    <LDevice inst="LD1"><LN0 lnClass="LLN0" inst="" lnType="ln0"/></LDevice>
  </Server></AccessPoint>
  <AccessPoint name="AP2"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="ln0"/></LDevice></Server></AccessPoint></IED>
  <IED name="B"><AccessPoint name="AP1"><Server><LDevice inst="LD1"><LN0 lnClass="LLN0" inst="" lnType="ln0"/></LDevice></Server></AccessPoint></IED>
  <DataTypeTemplates>
    <LNodeType id="ln0" lnClass="LLN0"><DO name="Mod" type="sps"/></LNodeType>
    <DOType id="sps" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"/></DOType>
  </DataTypeTemplates>
</SCL>
