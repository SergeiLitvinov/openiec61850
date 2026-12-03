<?xml version="1.0" encoding="UTF-8"?>
<!-- Original authored diagnostic/navigation fixture, MIT OR Apache-2.0.
     Deliberately invalid semantic references; no normative/vendor conformance claim. -->
<s:SCL xmlns:s="http://www.iec.ch/61850/2003/SCL" xmlns:v="urn:authored:vendor" version="2007" revision="B" release="4">
  <s:Header id="inspection-links"/>
  <s:Substation name="S"><s:VoltageLevel name="V"><s:Bay name="B" desc="Ток ⚡">
    <s:LNode iedName="A" ldInst="LD1" lnClass="LLN0"/>
    <s:LNode iedName="absent" ldInst="LD1" lnClass="LLN0"/>
    <s:LNode iedName="A" ldInst="absent" lnClass="LLN0"/>
    <s:LNode iedName="A" ldInst="LD1"/>
    <s:LNode iedName="None" lnClass="XCBR" lnInst="1"/>
    <s:Private type="authored"><s:LNode iedName="A" ldInst="LD1" lnClass="LLN0"/></s:Private>
    <v:LNode iedName="A" ldInst="LD1" lnClass="LLN0"><s:LNode iedName="A" ldInst="LD1" lnClass="LLN0"/></v:LNode>
    <LNode xmlns="" iedName="A" ldInst="LD1" lnClass="LLN0"/>
  </s:Bay></s:VoltageLevel></s:Substation>
  <s:IED name="A"><s:AccessPoint name="AP1"><s:Server>
    <s:LDevice inst="LD1"><s:LN0 lnClass="LLN0" inst="" lnType="ln0">
      <s:DataSet name="inputs">
        <s:FCDA lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/>
        <s:FCDA ldInst="absent" lnClass="LLN0" doName="Mod" fc="ST"/>
        <s:FCDA doName="Mod" fc="ST"/>
      </s:DataSet>
    </s:LN0></s:LDevice>
  </s:Server></s:AccessPoint></s:IED>
  <s:DataTypeTemplates>
    <s:LNodeType id="ln0" lnClass="LLN0"><s:DO name="Mod" type="sps"/><s:DO name="incomplete"/></s:LNodeType>
    <s:DOType id="sps" cdc="SPS"><s:DA name="stVal" bType="BOOLEAN" fc="ST"/></s:DOType>
  </s:DataTypeTemplates>
</s:SCL>
