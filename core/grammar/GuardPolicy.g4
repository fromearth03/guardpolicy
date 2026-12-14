grammar GuardPolicy;
@header {package security.parser;}
program: ruleDecl+ EOF;
singleRule: ruleDecl EOF;
ruleDecl: 'RULE' STRING 'WHEN' expression 'THEN' action (',' action)* ';';
expression: orExpr;
orExpr: andExpr ('OR' andExpr)*;
andExpr: unaryExpr ('AND' unaryExpr)*;
unaryExpr: 'NOT' unaryExpr | '(' expression ')' | comparison;
comparison: ID operator literal;
operator: '==' | '!=' | '>=' | '<=' | '>' | '<';
literal: NUMBER | STRING | 'true' | 'false';
action: ID;
ID: [a-zA-Z_] [a-zA-Z_0-9]*;
NUMBER: [0-9]+ ('.' [0-9]+)?;
STRING: '"' (~["\\\r\n] | '\\' ["\\])* '"';
COMMENT: '#' ~[\r\n]* -> skip;
WS: [ \t\r\n]+ -> skip;
INVALID: .;
